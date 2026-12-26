<!--
  Copyright © 2026 Trevor Mustatia. All rights reserved.
  Proprietary and confidential. Unauthorized copying, modification,
  distribution, or use of this file, via any medium, is strictly
  prohibited without prior written permission. See the repository's
  LICENSE file for the full terms.
-->

<script lang="ts">
  import { createEventDispatcher, onMount } from 'svelte';
  import { fetchParticipantDevices, type ParticipantDevice } from '../lib/devices';
  import { checkContactKeys, clearContactVerification, markContactVerified, safetyNumber } from '../lib/contact-keys';
  import type { DeviceKeypair } from '../lib/crypto';

  export let conversationId: string;
  export let participantId: string;
  export let participantUsername: string;
  export let myKeypair: DeviceKeypair;

  /** `changed` fires after the verification status was updated. */
  const dispatch = createEventDispatcher<{ close: void; changed: void }>();

  let theirDevices: ParticipantDevice[] = [];
  let groups: string[] | null = null;
  let verified = false;
  let loading = true;
  let error: string | null = null;

  onMount(async () => {
    try {
      const devices = await fetchParticipantDevices(conversationId);
      theirDevices = devices.filter((d) => !d.is_me);
      // This device's own key comes from this device, not the server: if the
      // server is telling others something different, the numbers won't match.
      const mine = devices
        .filter((d) => d.is_me)
        .map((d) => (d.device_id === myKeypair.deviceId ? { ...d, public_key: myKeypair.publicKey } : d));
      groups = await safetyNumber(
        { userId: mine[0]?.user_id ?? '', devices: mine },
        { userId: participantId, devices: theirDevices }
      );
      verified = checkContactKeys(participantId, theirDevices).verified;
    } catch (e) {
      console.error('Failed to work out the safety number:', e);
      error = "Couldn't load the safety number. Please try again.";
    } finally {
      loading = false;
    }
  });

  function setVerified(value: boolean) {
    if (value) markContactVerified(participantId, theirDevices);
    else clearContactVerification(participantId);
    verified = value;
    dispatch('changed');
  }
</script>

<svelte:window on:keydown={(e) => e.key === 'Escape' && dispatch('close')} />

<div class="fixed inset-0 z-[100] flex items-center justify-center">
  <div
    class="absolute inset-0 bg-black/80 backdrop-blur-sm"
    on:click={() => dispatch('close')}
    on:keydown={() => {}}
    role="button"
    tabindex="-1"
  ></div>

  <div
    class="relative w-[28rem] max-w-[90vw] max-h-[90vh] overflow-y-auto border-2 border-[#00ff00] bg-black p-6 space-y-4 text-sm text-[#00ff00]"
    role="dialog"
    aria-modal="true"
    aria-label="Safety number"
  >
    <h3 class="font-bold uppercase tracking-widest terminal-glow">{'>'} Safety number</h3>

    {#if loading}
      <p class="text-[#00aa00] animate-pulse">{'>'} Loading...</p>
    {:else if error}
      <p class="text-[#ffaa00]" role="alert">{'>'} {error}</p>
    {:else if !groups}
      <p class="text-[#ffaa00]">
        {'>'} No safety number yet: a device on your account or {participantUsername}'s hasn't finished setting up
        encryption. Try again once you've both opened Svalinn on every device.
      </p>
    {:else}
      <div class="grid grid-cols-4 gap-2 p-3 border border-[#00ff00] bg-[#0a0e0a] font-mono text-center" data-testid="safety-number">
        {#each groups as group}<span>{group}</span>{/each}
      </div>
      <p class="text-xs text-[#00aa00]">
        Compare this with the number {participantUsername} sees, in person or on a call. If they match, nobody is
        intercepting your messages. Don't compare them in this chat. The number changes when either of you adds or
        removes a device.
      </p>
      <p class={verified ? '' : 'text-[#00aa00]'}>
        {verified ? `✓ You verified ${participantUsername}` : `You haven't verified ${participantUsername}`}
      </p>
      <button
        type="button"
        class="w-full px-4 py-2 border border-[#00ff00] font-bold hover:bg-[#00ff00] hover:text-black transition-all"
        on:click={() => setVerified(!verified)}
      >
        {verified ? 'Remove verification' : 'They match: mark as verified'}
      </button>
    {/if}

    <button
      type="button"
      class="w-full px-4 py-2 border border-[#00aa00] text-[#00aa00] hover:text-[#00ff00] transition-all"
      on:click={() => dispatch('close')}
    >
      Close
    </button>
  </div>
</div>
