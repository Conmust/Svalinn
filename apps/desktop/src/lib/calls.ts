// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// 1:1 voice/video calls over plain peer-to-peer WebRTC. Signaling (who's
// calling whom, the offer/answer/ICE exchange) rides the existing
// authenticated WebSocket (see `wsClient` in `websocket.ts` and the relay in
// the server's `routes/ws.rs`); only the already-encrypted media itself
// flows browser-to-browser (or through the TURN relay as a fallback -- see
// `routes/calls.rs` for how its credentials are minted).
//
// Scope is deliberately 1:1 only: a mesh of peer connections stops scaling
// past a handful of participants, so group calls would need a media server
// (SFU) instead -- a separate, much bigger piece of work. For the same
// reason, screen sharing below is 1:1-call-only too: the multi-person voice
// channels in `voiceChannel.ts` are audio-only today (no video at all), and
// adding a shared screen to an N-person mesh means renegotiating with every
// other participant at once -- a meaningfully bigger piece of work than
// extending a connection that already has exactly one peer.
//
// --- Screen sharing and renegotiation --------------------------------------
//
// Every call so far only ever negotiates ONE offer/answer pair, right at
// the start (the caller's initial offer in `startCall`, the callee's
// answer in `acceptCall`). Screen sharing is the first thing that adds a
// track to an ALREADY-connected call, which needs a second, later
// offer/answer round (a "renegotiation") over the same peer connection --
// and unlike the first round, either side can legitimately be the one who
// needs to renegotiate (whichever one starts sharing their screen), so the
// two renegotiations could in principle collide if both happened at once.
//
// This follows the standard "perfect negotiation" pattern for exactly that
// reason: one side of every call is arbitrarily `polite` (the callee, since
// they're already reacting to the other side's signaling) and the other
// `impolite` (the caller). When a collision happens -- an offer arrives
// while this side already has one of its own in flight -- the polite side
// rolls back its own offer and accepts the incoming one; the impolite side
// ignores the incoming one and keeps its own. Only one side's screen-share
// toggle can realistically race the other's within the same few
// milliseconds, so this is far more about correctness under the rare race
// than something expected to trigger often in practice. See
// `createPeerConnection`'s `polite` parameter and the `webrtc-offer`
// handler in `initCallSignaling` below.
//
// The sharer also tells the peer explicitly, via `screen-share-start`/
// `screen-share-stop`, which incoming video track (once the renegotiated
// SDP's `ontrack` fires) is the screen rather than inferring it from the
// SDP itself -- see `remoteScreenStream`'s doc comment.

import { writable, type Writable } from 'svelte/store';
import { apiFetch, apiBase } from './api';
import { wsClient } from './websocket';
import { getCurrentUser } from './auth';

export type CallStatus =
  | 'idle'
  | 'outgoing' // we called someone, waiting for them to answer
  | 'incoming' // someone is calling us, waiting for us to answer
  | 'connecting' // answered, WebRTC is negotiating
  | 'connected'
  | 'ended';

export interface CallState {
  status: CallStatus;
  peerId: string | null;
  peerUsername: string | null;
  withVideo: boolean;
  /** Why the call ended, shown briefly before the overlay clears itself. */
  endReason: string | null;
}

const initialState: CallState = {
  status: 'idle',
  peerId: null,
  peerUsername: null,
  withVideo: true,
  endReason: null,
};

export const callState: Writable<CallState> = writable(initialState);
export const localStream: Writable<MediaStream | null> = writable(null);
export const remoteStream: Writable<MediaStream | null> = writable(null);
export const micMuted: Writable<boolean> = writable(false);
export const cameraOff: Writable<boolean> = writable(false);

/** This device's own screen-share capture, while active. Distinct from
 * `localStream` (the camera/mic) -- both can be live at once, since sharing
 * your screen doesn't stop your camera or mic. */
export const localScreenStream: Writable<MediaStream | null> = writable(null);
/** Whether THIS device is currently sharing its screen. */
export const sharingScreen: Writable<boolean> = writable(false);
/** The peer's screen-share video, while they're sharing -- kept separate
 * from `remoteStream` (their camera/mic) rather than merged into it,
 * because a renegotiated connection can carry both at once and the two
 * need to render differently (screen share full-size, camera as a small
 * corner feed). Which incoming video track is which is NOT inferred from
 * the SDP or the `MediaStream` it arrives on -- `createPeerConnection`'s
 * `ontrack` only assigns a newly-seen stream here when a `screen-share-
 * start` signal (see `initCallSignaling`) said to expect one next,
 * because stream/track identity alone can't reliably tell a screen-share
 * video apart from, say, a camera that was just turned on. */
export const remoteScreenStream: Writable<MediaStream | null> = writable(null);
/** Whether the PEER is currently sharing their screen -- set from the
 * explicit `screen-share-start`/`-stop` signal, not from track presence,
 * so the UI can show "X is sharing their screen" immediately rather than
 * waiting for the renegotiated SDP to actually arrive. */
export const peerSharingScreen: Writable<boolean> = writable(false);

let pc: RTCPeerConnection | null = null;
let localMedia: MediaStream | null = null;
let screenMedia: MediaStream | null = null;
let screenSender: RTCRtpSender | null = null;
// Buffers ICE candidates that arrive before the remote description is set
// (they can race the offer/answer over the WS).
let pendingCandidates: RTCIceCandidateInit[] = [];
let callTimeout: ReturnType<typeof setTimeout> | null = null;

// --- Perfect-negotiation state (see the header comment above) -------------
/** True for the callee (set in `acceptCall`), false for the caller (set in
 * `startCall`) -- decides who yields on a renegotiation collision. */
let polite = false;
/** True while this side's own renegotiation offer is in flight. */
let makingOffer = false;
/** Set when `polite` is false and this side ignores a colliding offer,
 * purely so the corresponding answer step can be skipped too -- never read
 * outside the `webrtc-offer` handler itself. */
let ignoreOffer = false;
/** Set by the `screen-share-start` signal; consumed by the next video
 * track `ontrack` sees, which `remoteScreenStream` (not `remoteStream`)
 * then gets -- see that store's doc comment for why this can't just be
 * inferred from the stream/track itself. */
let expectingPeerScreenTrack = false;

async function getIceServers(): Promise<RTCIceServer[]> {
  try {
    const res = await apiFetch(`${apiBase()}/api/v1/calls/turn-credentials`);
    if (!res.ok) throw new Error(`${res.status}`);
    const data = await res.json();
    return data.ice_servers ?? [];
  } catch (e) {
    console.error('Failed to fetch TURN credentials, falling back to STUN only:', e);
    return [{ urls: 'stun:stun.l.google.com:19302' }];
  }
}

function resetLocalMedia() {
  localMedia?.getTracks().forEach((t) => t.stop());
  localMedia = null;
  localStream.set(null);
}

/** Stops this device's own screen capture and clears its state, without
 * touching the peer connection or telling the peer -- callers that need
 * the peer told (a user-initiated `stopScreenShare`) send the signal
 * themselves; callers that are tearing down the whole call anyway
 * (`teardownPeerConnection`) don't need to, since the peer's own
 * `endCall`/`'call-hangup'` handling already clears everything on their
 * side. Also what the captured track's own `onended` (the browser's
 * built-in "Stop sharing" control, which the user can click without ever
 * touching this app's UI) falls back to -- see `startScreenShare`. */
function stopScreenCaptureLocalOnly() {
  screenMedia?.getTracks().forEach((t) => t.stop());
  screenMedia = null;
  screenSender = null;
  localScreenStream.set(null);
  sharingScreen.set(false);
}

function teardownPeerConnection() {
  if (pc) {
    pc.onicecandidate = null;
    pc.ontrack = null;
    pc.onconnectionstatechange = null;
    pc.close();
    pc = null;
  }
  pendingCandidates = [];
  remoteStream.set(null);
  stopScreenCaptureLocalOnly();
  remoteScreenStream.set(null);
  peerSharingScreen.set(false);
  expectingPeerScreenTrack = false;
  makingOffer = false;
  ignoreOffer = false;
}

function clearCallTimeout() {
  if (callTimeout) {
    clearTimeout(callTimeout);
    callTimeout = null;
  }
}

function endCall(reason: string | null) {
  clearCallTimeout();
  teardownPeerConnection();
  resetLocalMedia();
  micMuted.set(false);
  cameraOff.set(false);
  callState.update((s) => ({ ...s, status: 'ended', endReason: reason }));
  // Give the UI a moment to show the end reason, then fully reset.
  setTimeout(() => {
    callState.update((s) => (s.status === 'ended' ? { ...initialState } : s));
  }, 2500);
}

function sendSignal(type: string, toUser: string, payload: Record<string, unknown> = {}) {
  wsClient.send(type, { ...payload, to_user: toUser });
}

async function createPeerConnection(peerId: string, isPolite: boolean): Promise<RTCPeerConnection> {
  polite = isPolite;
  const iceServers = await getIceServers();
  const connection = new RTCPeerConnection({ iceServers });

  connection.onicecandidate = (event) => {
    if (event.candidate) {
      sendSignal('ice-candidate', peerId, { candidate: event.candidate.toJSON() });
    }
  };

  connection.ontrack = (event) => {
    const stream = event.streams[0] ?? null;
    if (expectingPeerScreenTrack && event.track.kind === 'video') {
      expectingPeerScreenTrack = false;
      remoteScreenStream.set(stream);
      // The peer's own `screen-share-stop` signal is what normally clears
      // this (see `initCallSignaling`), but that message could in
      // principle be lost on a flaky connection while the underlying
      // track still ends cleanly -- this is a second, independent way for
      // this side to notice the share is over rather than being stuck
      // showing its last frame forever.
      event.track.onended = () => remoteScreenStream.set(null);
      return;
    }
    remoteStream.set(stream);
  };

  connection.onconnectionstatechange = () => {
    if (connection.connectionState === 'connected') {
      clearCallTimeout();
      callState.update((s) => ({ ...s, status: 'connected' }));
    } else if (connection.connectionState === 'failed' || connection.connectionState === 'closed') {
      endCall('Call disconnected');
    }
  };

  return connection;
}

// Explicit audio constraints rather than `audio: true`. Chromium's WebView2
// (what the desktop app runs on Windows) applies its own built-in noise
// suppression/echo cancellation/gain control when these are requested, same
// as a regular Chrome tab -- this is NOT RNNoise specifically (a real RNNoise
// pipeline needs a WASM build run through an AudioWorklet, which isn't
// bundled here; see the comment on `NOISE_SUPPRESSION_AVAILABLE` below for
// why), but it's the same baseline improvement most calling apps ship with
// no extra dependencies, and it's a real step up from the raw mic signal.
const AUDIO_CONSTRAINTS: MediaTrackConstraints = {
  echoCancellation: true,
  noiseSuppression: true,
  autoGainControl: true,
};

async function acquireLocalMedia(withVideo: boolean): Promise<MediaStream> {
  const stream = await navigator.mediaDevices.getUserMedia({
    audio: AUDIO_CONSTRAINTS,
    video: withVideo,
  });
  localMedia = stream;
  localStream.set(stream);
  return stream;
}

/** Starts an outgoing call. `peerUsername` is just for display. */
export async function startCall(peerId: string, peerUsername: string, withVideo: boolean) {
  let current: CallState = initialState;
  callState.subscribe((s) => (current = s))();
  if (current.status !== 'idle' && current.status !== 'ended') return; // already in/starting a call

  callState.set({ status: 'outgoing', peerId, peerUsername, withVideo, endReason: null });

  try {
    const stream = await acquireLocalMedia(withVideo);
    pc = await createPeerConnection(peerId, false); // caller is impolite
    stream.getTracks().forEach((track) => pc!.addTrack(track, stream));

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    sendSignal('call-invite', peerId, {
      with_video: withVideo,
      from_username: getCurrentUser()?.username ?? '',
    });
    sendSignal('webrtc-offer', peerId, { sdp: offer });

    // Give up if nobody answers.
    callTimeout = setTimeout(() => {
      sendSignal('call-cancel', peerId);
      endCall('No answer');
    }, 45000);
  } catch (e) {
    console.error('Failed to start call:', e);
    endCall(mediaErrorMessage(e));
  }
}

/** Accepts the current incoming call. */
export async function acceptCall() {
  let current: CallState = initialState;
  callState.subscribe((s) => (current = s))();
  if (current.status !== 'incoming' || !current.peerId) return;

  clearCallTimeout();
  callState.update((s) => ({ ...s, status: 'connecting' }));

  try {
    const stream = await acquireLocalMedia(current.withVideo);
    pc = await createPeerConnection(current.peerId, true); // callee is polite
    stream.getTracks().forEach((track) => pc!.addTrack(track, stream));

    if (pendingOffer) {
      await pc.setRemoteDescription(new RTCSessionDescription(pendingOffer));
      pendingOffer = null;
      for (const candidate of pendingCandidates) {
        await pc.addIceCandidate(new RTCIceCandidate(candidate));
      }
      pendingCandidates = [];

      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      sendSignal('call-accept', current.peerId);
      sendSignal('webrtc-answer', current.peerId, { sdp: answer });
    }
  } catch (e) {
    console.error('Failed to accept call:', e);
    const reason = mediaErrorMessage(e);
    // Distinguish "couldn't accept" from an actual decline so the caller
    // sees why the call ended instead of being told it was declined.
    if (current.peerId) sendSignal('call-reject', current.peerId, { reason });
    endCall(reason);
  }
}

/** Rejects/hangs up the current call, whatever state it's in. */
export function rejectOrHangUp() {
  let current: CallState = initialState;
  callState.subscribe((s) => (current = s))();
  if (!current.peerId) return;

  if (current.status === 'incoming') {
    sendSignal('call-reject', current.peerId);
    endCall(null);
  } else if (current.status === 'outgoing') {
    sendSignal('call-cancel', current.peerId);
    endCall(null);
  } else {
    sendSignal('call-hangup', current.peerId);
    endCall(null);
  }
}

export function toggleMic() {
  if (!localMedia) return;
  const audioTrack = localMedia.getAudioTracks()[0];
  if (!audioTrack) return;
  audioTrack.enabled = !audioTrack.enabled;
  micMuted.set(!audioTrack.enabled);
}

export function toggleCamera() {
  if (!localMedia) return;
  const videoTrack = localMedia.getVideoTracks()[0];
  if (!videoTrack) return;
  videoTrack.enabled = !videoTrack.enabled;
  cameraOff.set(!videoTrack.enabled);
}

/** Starts a fresh offer/answer round over the already-connected peer
 * connection, e.g. after adding or removing the screen-share track -- see
 * this file's header comment on why that needs its own round rather than
 * reusing the initial one, and how a collision with the peer doing the
 * same thing at once is resolved. */
async function renegotiate(peerId: string) {
  if (!pc) return;
  try {
    makingOffer = true;
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    sendSignal('webrtc-offer', peerId, { sdp: offer });
  } catch (e) {
    console.error('Failed to renegotiate the call:', e);
  } finally {
    makingOffer = false;
  }
}

/** Starts sharing this device's screen into the current (already-connected)
 * call. A no-op if there's no connected call, or a share is already in
 * progress. */
export async function startScreenShare() {
  const peerId = currentCallState().peerId;
  if (!pc || currentCallState().status !== 'connected' || !peerId || screenMedia) return;

  try {
    // `audio: false` -- sharing system/tab audio varies a lot by platform
    // and adds a second audio track that would need its own mixing/mute
    // story; out of scope for a first version of this feature.
    const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
    const track = stream.getVideoTracks()[0];
    if (!track) {
      stream.getTracks().forEach((t) => t.stop());
      return;
    }
    screenMedia = stream;
    localScreenStream.set(stream);
    sharingScreen.set(true);
    // The browser's own "Stop sharing" bar/control ends the track directly,
    // bypassing `stopScreenShare` entirely -- this is what notices that and
    // keeps our state (and the peer's) in sync either way.
    track.onended = () => {
      void stopScreenShare();
    };
    screenSender = pc.addTrack(track, stream);
    sendSignal('screen-share-start', peerId);
    await renegotiate(peerId);
  } catch (e) {
    // Most commonly the user dismissing the OS's screen/window picker --
    // not a real failure, so no `endCall`/error surfaced, just no-op back
    // to "not sharing".
    console.error('Failed to start screen sharing:', e);
    stopScreenCaptureLocalOnly();
  }
}

/** Stops this device's own screen share, if one is in progress, and tells
 * the peer. Safe to call unconditionally (e.g. from a toggle button). */
export async function stopScreenShare() {
  if (!screenMedia) return;
  const peerId = currentCallState().peerId;
  const sender = screenSender; // captured before it's cleared below
  stopScreenCaptureLocalOnly();
  if (pc && sender) {
    try {
      pc.removeTrack(sender);
    } catch (e) {
      console.error('Failed to remove the screen-share track:', e);
    }
  }
  if (pc && peerId) {
    sendSignal('screen-share-stop', peerId);
    await renegotiate(peerId);
  }
}

function mediaErrorMessage(e: unknown): string {
  if (e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'PermissionDeniedError')) {
    return 'Camera/microphone permission denied';
  }
  if (e instanceof DOMException && e.name === 'NotFoundError') {
    return 'No camera/microphone found';
  }
  if (e instanceof DOMException && e.name === 'NotReadableError') {
    // Thrown when the camera/mic is already claimed by another
    // application or browser tab -- common when testing two accounts on
    // one machine, which only has one camera between them.
    return 'Camera/microphone already in use elsewhere';
  }
  return 'Call failed';
}

// Buffers the remote offer until the user accepts (we don't want to touch
// media devices before that).
let pendingOffer: RTCSessionDescriptionInit | null = null;

function currentCallState(): CallState {
  let current: CallState = initialState;
  callState.subscribe((s) => (current = s))();
  return current;
}

/** Whether `fromUser` is the specific peer the CURRENT call session is
 * with. The server's own relay check (`relay_dm_signal` in `routes/ws.rs`)
 * only verifies that sender and recipient share SOME DM conversation --
 * deliberately coarse, since it has no notion of "who's in a call with
 * whom" to check against. That means, without this check, any of a user's
 * DM contacts (not just the one they're actually calling) could forge a
 * `call-hangup`/`call-reject`/`call-busy`/`call-cancel` to kill an
 * unrelated ongoing call, or race a forged `webrtc-answer`/`ice-candidate`
 * against the real peer's to hijack the WebRTC negotiation before it
 * completes. `from_user` itself IS trustworthy -- the server stamps it
 * server-side from the authenticated sender, never trusting a
 * client-supplied value -- so comparing it to `callState.peerId` here is
 * sufficient to scope every signaling event to the actual call it claims
 * to belong to. */
function isFromCurrentPeer(fromUser: string): boolean {
  return currentCallState().peerId === fromUser;
}

/** Wires up the WS listeners. Call once, e.g. from App.svelte on mount. */
export function initCallSignaling() {
  wsClient.on('call-invite', (data: { from_user: string; with_video: boolean; from_username?: string }) => {
    const current = currentCallState();
    // Already on a call: let the caller know we're busy instead of silently dropping it.
    if (current.status !== 'idle' && current.status !== 'ended') {
      sendSignal('call-busy', data.from_user);
      return;
    }
    callState.set({
      status: 'incoming',
      peerId: data.from_user,
      peerUsername: data.from_username || 'Someone',
      withVideo: data.with_video,
      endReason: null,
    });
    callTimeout = setTimeout(() => endCall('Missed call'), 45000);
  });

  wsClient.on('webrtc-offer', async (data: { from_user: string; sdp: RTCSessionDescriptionInit }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    if (!pc) {
      // No peer connection yet: this is the very first offer, from a call
      // we haven't accepted -- buffer it for `acceptCall` the same as
      // before, rather than trying to answer it here.
      pendingOffer = data.sdp;
      return;
    }
    // A second (or later) offer on an already-connected call is a
    // renegotiation -- most commonly the peer starting/stopping their
    // screen share (see this file's header comment on perfect
    // negotiation). Both sides can initiate one, so this has to handle
    // the case where this side is ALSO mid-offer at the same moment.
    try {
      const offerCollision = pc.signalingState !== 'stable' || makingOffer;
      ignoreOffer = !polite && offerCollision;
      if (ignoreOffer) return;
      if (offerCollision) {
        await Promise.all([
          pc.setLocalDescription({ type: 'rollback' }),
          pc.setRemoteDescription(new RTCSessionDescription(data.sdp)),
        ]);
      } else {
        await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
      }
      for (const candidate of pendingCandidates) {
        await pc.addIceCandidate(new RTCIceCandidate(candidate));
      }
      pendingCandidates = [];
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      sendSignal('webrtc-answer', data.from_user, { sdp: answer });
    } catch (e) {
      console.error('Failed to handle a renegotiation offer:', e);
    }
  });

  wsClient.on('screen-share-start', (data: { from_user: string }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    expectingPeerScreenTrack = true;
    peerSharingScreen.set(true);
  });

  wsClient.on('screen-share-stop', (data: { from_user: string }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    expectingPeerScreenTrack = false;
    remoteScreenStream.set(null);
    peerSharingScreen.set(false);
  });

  wsClient.on('webrtc-answer', async (data: { from_user: string; sdp: RTCSessionDescriptionInit }) => {
    if (!pc || !isFromCurrentPeer(data.from_user)) return;
    await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
    for (const candidate of pendingCandidates) {
      await pc.addIceCandidate(new RTCIceCandidate(candidate));
    }
    pendingCandidates = [];
  });

  wsClient.on('ice-candidate', async (data: { from_user: string; candidate: RTCIceCandidateInit }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    if (pc && pc.remoteDescription) {
      await pc.addIceCandidate(new RTCIceCandidate(data.candidate));
    } else {
      pendingCandidates.push(data.candidate);
    }
  });

  wsClient.on('call-accept', (data: { from_user: string }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    callState.update((s) => ({ ...s, status: 'connecting' }));
  });

  wsClient.on('call-reject', (data: { from_user: string; reason?: string }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    endCall(data?.reason || 'Call declined');
  });
  wsClient.on('call-busy', (data: { from_user: string }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    endCall('User is busy');
  });
  wsClient.on('call-cancel', (data: { from_user: string }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    endCall('Call cancelled');
  });
  wsClient.on('call-hangup', (data: { from_user: string }) => {
    if (!isFromCurrentPeer(data.from_user)) return;
    endCall(null);
  });
}
