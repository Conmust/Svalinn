<!--
  Copyright © 2026 Trevor Mustatia. All rights reserved.
  Proprietary and confidential. Unauthorized copying, modification,
  distribution, or use of this file, via any medium, is strictly
  prohibited without prior written permission. See the repository's
  LICENSE file for the full terms.
-->

<script lang="ts">
  import { onMount, onDestroy, createEventDispatcher } from 'svelte';
  import QRCode from 'qrcode';
  import { wsClient } from '../lib/websocket';
  import { apiBase } from '../lib/api';
  import {
    fetchFriends,
    fetchFriendRequests,
    sendFriendRequest,
    acceptFriendRequest,
    deleteFriendRequest,
    removeFriend,
    fetchMyInviteCode,
    regenerateMyInviteCode,
    previewInviteCode,
    redeemInviteCode,
    type Friend,
    type FriendRequest,
    type InviteCodePreview,
  } from '../lib/friends';
  import { createConversation } from '../lib/conversations';
  import { autofocus } from '../lib/actions';
  import PatronBadge from './PatronBadge.svelte';
  import BetaBadge from './BetaBadge.svelte';
  import Avatar from './Avatar.svelte';

  const dispatch = createEventDispatcher();

  type Tab = 'online' | 'all' | 'pending' | 'add';
  let tab: Tab = 'online';

  let friends: Friend[] = [];
  let incoming: FriendRequest[] = [];
  let outgoing: FriendRequest[] = [];
  let loading = true;
  let loadError = '';

  // "Add Friend" form
  let addUsername = '';
  let addBusy = false;
  let addError = '';
  let addSuccess = '';

  // My own invite code (privacy-preserving alternative to username search
  // -- share a link/code instead of being found by guessable usernames).
  let myCode = '';
  let myCodeLoading = true;
  let myCodeBusy = false;
  let myCodeError = '';
  let myCodeCopied = false;
  let myLinkCopied = false;
  let showMyQr = false;
  let myQrDataUrl = '';

  // The public landing page at `/invite/:code` (see `routes::friends`'s
  // `invite_landing_page` on the server) is what makes the code actually
  // useful as a link or QR: someone who scans it off a phone has no
  // Svalinn session to call the normal, authenticated preview endpoint
  // with, so it has to lead somewhere that doesn't need one.
  $: myInviteLink = myCode ? `${apiBase()}/invite/${myCode}` : '';

  // Regenerated lazily, only once someone actually opens the QR, rather
  // than on every keystroke-adjacent re-render of this component.
  async function handleToggleQr() {
    showMyQr = !showMyQr;
    if (showMyQr && myInviteLink && !myQrDataUrl) {
      try {
        myQrDataUrl = await QRCode.toDataURL(myInviteLink);
      } catch {
        // Leave myQrDataUrl empty -- the link and the raw code are both
        // still shown and usable without the image.
      }
    }
  }

  // Redeeming someone else's code
  let codeInput = '';
  let codePreview: InviteCodePreview | null = null;
  let codePreviewError = '';
  let codeBusy = false;
  let codeSuccess = '';

  async function loadMyCode() {
    myCodeLoading = true;
    myCodeError = '';
    try {
      myCode = await fetchMyInviteCode();
    } catch (e: any) {
      myCodeError = e.message || 'Failed to load your invite code';
    } finally {
      myCodeLoading = false;
    }
  }

  async function handleRegenerateCode() {
    if (!confirm('This invalidates your current invite code -- anyone who had the old one can no longer use it to add you. Continue?')) return;
    myCodeBusy = true;
    myCodeError = '';
    try {
      myCode = await regenerateMyInviteCode();
      // The old code's QR image (and link) is now stale -- drop it, and
      // regenerate right away if the QR view is currently open, so it
      // never silently keeps showing one that no longer works.
      myQrDataUrl = '';
      if (showMyQr) {
        try {
          myQrDataUrl = await QRCode.toDataURL(myInviteLink);
        } catch {
          // Link and raw code are still shown and usable without the image.
        }
      }
    } catch (e: any) {
      myCodeError = e.message || 'Failed to regenerate invite code';
    } finally {
      myCodeBusy = false;
    }
  }

  async function handleCopyCode() {
    try {
      await navigator.clipboard.writeText(myCode);
      myCodeCopied = true;
      setTimeout(() => (myCodeCopied = false), 1500);
    } catch {
      // Clipboard access can fail silently (permissions, non-HTTPS
      // context); the code is still shown on screen for manual copy.
    }
  }

  async function handleCopyLink() {
    try {
      await navigator.clipboard.writeText(myInviteLink);
      myLinkCopied = true;
      setTimeout(() => (myLinkCopied = false), 1500);
    } catch {
      // Same fallback as handleCopyCode: the link is still shown (and, if
      // the QR view is open, the QR itself) for manual copy/scan.
    }
  }

  async function handlePreviewCode(e: Event) {
    e.preventDefault();
    const code = codeInput.trim();
    if (!code) return;
    codeBusy = true;
    codePreviewError = '';
    codePreview = null;
    codeSuccess = '';
    try {
      codePreview = await previewInviteCode(code);
    } catch (e: any) {
      codePreviewError = e.message || 'That invite code is invalid';
    } finally {
      codeBusy = false;
    }
  }

  async function handleRedeemCode() {
    if (!codePreview) return;
    codeBusy = true;
    codePreviewError = '';
    try {
      const result = await redeemInviteCode(codeInput.trim());
      codeSuccess = result
        ? `Friend request sent to ${codePreview.username}.`
        : `You and ${codePreview.username} are now friends.`;
      codeInput = '';
      codePreview = null;
      await loadAll();
    } catch (e: any) {
      codePreviewError = e.message || 'Failed to redeem invite code';
    } finally {
      codeBusy = false;
    }
  }

  $: onlineFriends = friends.filter(f => f.is_online);
  $: pendingCount = incoming.length + outgoing.length;

  const statusConfig: Record<string, { color: string; glow: string }> = {
    online: { color: '#00ff00', glow: '0 0 8px #00ff00' },
    idle: { color: '#ffaa00', glow: '0 0 8px #ffaa00' },
    busy: { color: '#ff0000', glow: '0 0 8px #ff0000' },
    away: { color: '#ff6600', glow: '0 0 8px #ff6600' },
    invisible: { color: '#666666', glow: '0 0 8px #666666' },
    offline: { color: '#444444', glow: 'none' },
  };

  function getStatusStyle(status: string | undefined) {
    const config = (status && statusConfig[status]) || statusConfig.offline;
    return `background-color: ${config.color}; box-shadow: ${config.glow};`;
  }

  async function loadAll() {
    loading = true;
    loadError = '';
    try {
      const [friendsList, requests] = await Promise.all([fetchFriends(), fetchFriendRequests()]);
      friends = friendsList;
      incoming = requests.incoming;
      outgoing = requests.outgoing;
    } catch (e: any) {
      loadError = e.message || 'Failed to load friends';
    } finally {
      loading = false;
    }
  }

  async function handleAddFriend(e: Event) {
    e.preventDefault();
    const username = addUsername.trim();
    if (!username) return;
    addBusy = true;
    addError = '';
    addSuccess = '';
    try {
      const result = await sendFriendRequest(username);
      addUsername = '';
      addSuccess = result ? `Friend request sent to ${username}.` : `You and ${username} are now friends.`;
      await loadAll();
    } catch (e: any) {
      addError = e.message || 'Failed to send friend request';
    } finally {
      addBusy = false;
    }
  }

  async function handleAccept(request: FriendRequest) {
    try {
      await acceptFriendRequest(request.id);
      await loadAll();
    } catch (e: any) {
      loadError = e.message || 'Failed to accept friend request';
    }
  }

  async function handleDeclineOrCancel(request: FriendRequest) {
    try {
      await deleteFriendRequest(request.id);
      await loadAll();
    } catch (e: any) {
      loadError = e.message || 'Failed to remove friend request';
    }
  }

  async function handleRemoveFriend(friend: Friend) {
    try {
      await removeFriend(friend.id);
      friends = friends.filter(f => f.id !== friend.id);
    } catch (e: any) {
      loadError = e.message || 'Failed to remove friend';
    }
  }

  async function handleMessage(friend: Friend) {
    try {
      const conversation = await createConversation(friend.id);
      dispatch('openConversation', conversation);
    } catch (e: any) {
      loadError = e.message || 'Failed to start conversation';
    }
  }

  // Live updates. Every handler just reloads rather than trying to
  // patch `friends`/`incoming`/`outgoing` in place -- these lists are
  // small and this keeps every code path (including the ones below that
  // caused the event) consistent with a single source of truth.
  function onPresence(data: { user_id: string; status: string }) {
    friends = friends.map(f =>
      f.id === data.user_id ? { ...f, status: data.status, is_online: data.status !== 'offline' } : f
    );
  }
  function onFriendsChanged() {
    loadAll();
  }

  onMount(() => {
    loadAll();
    loadMyCode();
    wsClient.on('presence_updated', onPresence);
    wsClient.on('friend_request_received', onFriendsChanged);
    wsClient.on('friend_request_accepted', onFriendsChanged);
    wsClient.on('friend_request_declined', onFriendsChanged);
    wsClient.on('friend_request_cancelled', onFriendsChanged);
    wsClient.on('friend_removed', onFriendsChanged);
  });

  onDestroy(() => {
    wsClient.off('presence_updated', onPresence);
    wsClient.off('friend_request_received', onFriendsChanged);
    wsClient.off('friend_request_accepted', onFriendsChanged);
    wsClient.off('friend_request_declined', onFriendsChanged);
    wsClient.off('friend_request_cancelled', onFriendsChanged);
    wsClient.off('friend_removed', onFriendsChanged);
  });
</script>

<div class="flex-1 flex flex-col h-full min-w-0 bg-black">
  <!-- Header / Tabs -->
  <div class="border-b-2 border-[#00ff00] px-4 py-3 flex items-center gap-4 flex-wrap">
    <h2 class="text-sm font-bold uppercase tracking-widest text-[#00ff00] terminal-glow flex items-center gap-2">
      <svg xmlns="http://www.w3.org/2000/svg" class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M17 20h5v-2a4 4 0 00-3-3.87M9 20H4v-2a4 4 0 013-3.87m6-1.13a4 4 0 10-4-4 4 4 0 004 4zm6 0a4 4 0 10-4-4" />
      </svg>
      {'>'} Friends
    </h2>
    <div class="flex gap-1 text-xs uppercase tracking-wider" role="tablist">
      <button type="button" role="tab" aria-selected={tab === 'online'}
        class="px-3 py-1.5 rounded transition-all {tab === 'online' ? 'bg-[#00ff00] text-black font-bold' : 'text-[#00aa00] hover:bg-[rgba(0,255,0,0.1)]'}"
        on:click={() => (tab = 'online')}>Online</button>
      <button type="button" role="tab" aria-selected={tab === 'all'}
        class="px-3 py-1.5 rounded transition-all {tab === 'all' ? 'bg-[#00ff00] text-black font-bold' : 'text-[#00aa00] hover:bg-[rgba(0,255,0,0.1)]'}"
        on:click={() => (tab = 'all')}>All</button>
      <button type="button" role="tab" aria-selected={tab === 'pending'}
        class="px-3 py-1.5 rounded transition-all flex items-center gap-1.5 {tab === 'pending' ? 'bg-[#00ff00] text-black font-bold' : 'text-[#00aa00] hover:bg-[rgba(0,255,0,0.1)]'}"
        on:click={() => (tab = 'pending')}>
        Pending
        {#if pendingCount > 0}
          <span class="min-w-[1.1rem] h-[1.1rem] px-1 flex items-center justify-center rounded-full text-[10px] {tab === 'pending' ? 'bg-black text-[#00ff00]' : 'bg-[#00ff00] text-black'}">{pendingCount}</span>
        {/if}
      </button>
      <button type="button" role="tab" aria-selected={tab === 'add'}
        class="px-3 py-1.5 rounded transition-all {tab === 'add' ? 'bg-[#00ff00] text-black font-bold' : 'border border-[#00ff00] text-[#00ff00] hover:bg-[#00ff00] hover:text-black'}"
        on:click={() => (tab = 'add')}>+ Add Friend</button>
    </div>
  </div>

  <div class="flex-1 overflow-y-auto custom-scrollbar p-4">
    {#if loadError}
      <div class="text-xs text-red-500 terminal-glow mb-3">{'>'} {loadError}</div>
    {/if}

    {#if tab === 'add'}
      <div class="max-w-md">
        <h3 class="text-sm font-bold text-[#00ff00] uppercase tracking-wider mb-1 terminal-glow">Add a friend</h3>
        <p class="text-xs text-[#00aa00] mb-3">You can add a friend by their exact username.</p>
        <form on:submit={handleAddFriend} class="flex gap-2">
          <input
            bind:value={addUsername}
            type="text"
            class="flex-1 bg-[#0a0e0a] border border-[#00ff00] px-3 py-2 text-[#00ff00] text-sm focus:outline-none"
            placeholder="Enter a username"
            use:autofocus
          />
          <button type="submit" disabled={addBusy || !addUsername.trim()}
            class="px-4 py-2 bg-[#00ff00] text-black font-bold text-sm hover:bg-[#00aa00] transition-all disabled:opacity-50 terminal-glow">
            Send Request
          </button>
        </form>
        {#if addError}
          <div class="text-xs text-red-500 terminal-glow mt-2">{'>'} {addError}</div>
        {/if}
        {#if addSuccess}
          <div class="text-xs text-[#00ff00] terminal-glow mt-2">{'>'} {addSuccess}</div>
        {/if}

        <div class="mt-8 pt-6 border-t border-[#00aa00]/30">
          <h3 class="text-sm font-bold text-[#00ff00] uppercase tracking-wider mb-1 terminal-glow">Add by invite code</h3>
          <p class="text-xs text-[#00aa00] mb-3">
            Codes only work for whoever you share them with -- unlike a username, nobody can find you by guessing one.
          </p>
          <form on:submit={handlePreviewCode} class="flex gap-2">
            <input
              bind:value={codeInput}
              type="text"
              class="flex-1 bg-[#0a0e0a] border border-[#00ff00] px-3 py-2 text-[#00ff00] text-sm focus:outline-none uppercase tracking-wider"
              placeholder="Paste an invite code"
            />
            <button type="submit" disabled={codeBusy || !codeInput.trim()}
              class="px-4 py-2 border border-[#00ff00] text-[#00ff00] font-bold text-sm hover:bg-[#00ff00] hover:text-black transition-all disabled:opacity-50">
              Look up
            </button>
          </form>
          {#if codePreviewError}
            <div class="text-xs text-red-500 terminal-glow mt-2">{'>'} {codePreviewError}</div>
          {/if}
          {#if codePreview}
            <div class="flex items-center gap-2 mt-3 px-3 py-2 rounded border border-[#00ff00]/40">
              <Avatar url={codePreview.avatar_url} label={codePreview.username} className="w-9 h-9 border-2 border-[#00ff00] font-bold text-sm terminal-glow" />
              <div class="flex-1 min-w-0 text-sm text-[#00ff00] terminal-glow truncate">{codePreview.username}</div>
              <button type="button" disabled={codeBusy} class="px-3 py-1 text-xs bg-[#00ff00] text-black font-bold hover:bg-[#00aa00] transition-all disabled:opacity-50" on:click={handleRedeemCode}>
                Add
              </button>
            </div>
          {/if}
          {#if codeSuccess}
            <div class="text-xs text-[#00ff00] terminal-glow mt-2">{'>'} {codeSuccess}</div>
          {/if}
        </div>

        <div class="mt-8 pt-6 border-t border-[#00aa00]/30">
          <h3 class="text-sm font-bold text-[#00ff00] uppercase tracking-wider mb-1 terminal-glow">Your invite code</h3>
          <p class="text-xs text-[#00aa00] mb-3">Share this with someone so they can add you without knowing your username.</p>
          {#if myCodeLoading}
            <div class="text-xs text-[#00aa00]">Loading…</div>
          {:else}
            <div class="flex items-center gap-2">
              <code class="flex-1 bg-[#0a0e0a] border border-[#00ff00] px-3 py-2 text-[#00ff00] text-sm tracking-widest terminal-glow">{myCode}</code>
              <button type="button" class="px-3 py-2 text-xs border border-[#00ff00] text-[#00ff00] hover:bg-[#00ff00] hover:text-black transition-all" on:click={handleCopyCode}>
                {myCodeCopied ? 'Copied!' : 'Copy'}
              </button>
              <button type="button" disabled={myCodeBusy} class="px-3 py-2 text-xs border border-[#00aa00] text-[#00aa00] hover:border-red-500 hover:text-red-500 transition-all disabled:opacity-50" on:click={handleRegenerateCode}>
                Regenerate
              </button>
            </div>
            <div class="flex items-center gap-2 mt-2">
              <button type="button" class="flex-1 px-3 py-2 text-xs border border-[#00aa00] text-[#00aa00] hover:border-[#00ff00] hover:text-[#00ff00] transition-all" on:click={handleCopyLink}>
                {myLinkCopied ? 'Copied!' : 'Copy link'}
              </button>
              <button type="button" class="flex-1 px-3 py-2 text-xs border border-[#00aa00] text-[#00aa00] hover:border-[#00ff00] hover:text-[#00ff00] transition-all" on:click={handleToggleQr}>
                {showMyQr ? 'Hide QR' : 'Show QR'}
              </button>
            </div>
            {#if showMyQr}
              <div class="flex flex-col items-center gap-2 mt-3 p-3 border border-[#00aa00]/40">
                {#if myQrDataUrl}
                  <img src={myQrDataUrl} alt="QR code for your Svalinn invite link" class="w-40 h-40 bg-white p-2" />
                {:else}
                  <div class="text-xs text-[#00aa00]">Generating…</div>
                {/if}
                <p class="text-[0.65rem] text-[#00aa00] text-center break-all">{myInviteLink}</p>
              </div>
            {/if}
          {/if}
          {#if myCodeError}
            <div class="text-xs text-red-500 terminal-glow mt-2">{'>'} {myCodeError}</div>
          {/if}
        </div>
      </div>
    {:else if loading}
      <div class="flex items-center justify-center py-12">
        <div class="animate-pulse border-2 border-[#00ff00] w-6 h-6"></div>
      </div>
    {:else if tab === 'pending'}
      {#if incoming.length === 0 && outgoing.length === 0}
        <div class="text-center text-[#00aa00] text-sm py-8 terminal-glow">{'>'} No pending friend requests</div>
      {:else}
        {#if incoming.length > 0}
          <h3 class="text-xs font-bold text-[#00aa00] uppercase tracking-widest mb-2">Incoming — {incoming.length}</h3>
          <div class="space-y-1 mb-6">
            {#each incoming as request (request.id)}
              <div class="flex items-center gap-2 px-3 py-2 rounded hover:bg-[rgba(0,255,0,0.05)]">
                <Avatar url={request.sender_avatar_url} label={request.sender_username} className="w-9 h-9 border-2 border-[#00ff00] font-bold text-sm terminal-glow" />
                <div class="flex-1 min-w-0 text-sm text-[#00ff00] terminal-glow truncate">{request.sender_username}</div>
                <button type="button" class="px-3 py-1 text-xs border border-[#00ff00] text-[#00ff00] hover:bg-[#00ff00] hover:text-black transition-all" on:click={() => handleAccept(request)}>Accept</button>
                <button type="button" class="px-3 py-1 text-xs border border-[#00aa00] text-[#00aa00] hover:border-red-500 hover:text-red-500 transition-all" on:click={() => handleDeclineOrCancel(request)}>Decline</button>
              </div>
            {/each}
          </div>
        {/if}
        {#if outgoing.length > 0}
          <h3 class="text-xs font-bold text-[#00aa00] uppercase tracking-widest mb-2">Outgoing — {outgoing.length}</h3>
          <div class="space-y-1">
            {#each outgoing as request (request.id)}
              <div class="flex items-center gap-2 px-3 py-2 rounded hover:bg-[rgba(0,255,0,0.05)]">
                <Avatar url={request.recipient_avatar_url} label={request.recipient_username} className="w-9 h-9 border-2 border-[#00ff00] font-bold text-sm terminal-glow" />
                <div class="flex-1 min-w-0 text-sm text-[#00ff00] terminal-glow truncate">{request.recipient_username}</div>
                <span class="text-xs text-[#00aa00] italic">Pending</span>
                <button type="button" class="px-3 py-1 text-xs border border-[#00aa00] text-[#00aa00] hover:border-red-500 hover:text-red-500 transition-all" on:click={() => handleDeclineOrCancel(request)}>Cancel</button>
              </div>
            {/each}
          </div>
        {/if}
      {/if}
    {:else}
      {@const shown = tab === 'online' ? onlineFriends : friends}
      {#if shown.length === 0}
        <div class="text-center text-[#00aa00] text-sm py-8 terminal-glow">
          {'>'} {tab === 'online' ? 'No friends online right now' : 'No friends yet — try "+ Add Friend"'}
        </div>
      {:else}
        <h3 class="text-xs font-bold text-[#00aa00] uppercase tracking-widest mb-2">
          {tab === 'online' ? 'Online' : 'All Friends'} — {shown.length}
        </h3>
        <div class="space-y-1">
          {#each shown as friend (friend.id)}
            <div class="flex items-center gap-2 px-3 py-2 rounded hover:bg-[rgba(0,255,0,0.05)] group">
              <div class="relative flex-shrink-0">
                <Avatar url={friend.avatar_url} label={friend.username} className="w-9 h-9 border-2 border-[#00ff00] font-bold text-sm terminal-glow" />
                <div class="absolute bottom-0 right-0 w-3 h-3 border-2 border-black rounded-full" style={getStatusStyle(friend.status)}></div>
              </div>
              <div class="flex-1 min-w-0 flex items-center gap-1">
                <div class="text-sm text-[#00ff00] terminal-glow truncate">{friend.username}</div>
                {#if (friend.patron_tier && friend.patron_tier !== 'free') || friend.is_site_owner}
                  <PatronBadge tier={friend.patron_tier} emblem={friend.badge_emblem} isSiteOwner={!!friend.is_site_owner} size="small" />
                {/if}
                {#if friend.has_beta_badge}
                  <BetaBadge size="small" />
                {/if}
              </div>
              <button type="button" class="px-3 py-1 text-xs border border-[#00ff00] text-[#00ff00] hover:bg-[#00ff00] hover:text-black transition-all opacity-0 group-hover:opacity-100" on:click={() => handleMessage(friend)}>Message</button>
              <button type="button" class="px-2 py-1 text-xs border border-[#00aa00] text-[#00aa00] hover:border-red-500 hover:text-red-500 transition-all opacity-0 group-hover:opacity-100" title="Remove friend" aria-label="Remove friend" on:click={() => handleRemoveFriend(friend)}>✕</button>
            </div>
          {/each}
        </div>
      {/if}
    {/if}
  </div>
</div>
