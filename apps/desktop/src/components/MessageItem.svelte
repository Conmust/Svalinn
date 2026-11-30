<!--
  Copyright © 2026 Trevor Mustatia. All rights reserved.
  Proprietary and confidential. Unauthorized copying, modification,
  distribution, or use of this file, via any medium, is strictly
  prohibited without prior written permission. See the repository's
  LICENSE file for the full terms.
-->

<script lang="ts">
  import { fileUrl } from '../lib/api';
  import { createEventDispatcher, tick } from 'svelte';
  import ReactionPicker from './ReactionPicker.svelte';
  import Avatar from './Avatar.svelte';
  import type { Message } from '../lib/messages';
  import { splitMentionSegments } from '../lib/mentions';

  export let message: Message;
  export let currentUserId: string = '';
  /** Owner, admin or moderator of this server. */
  export let canModerate: boolean = false;
  export let showHeader: boolean = true;
  export let selectionMode: boolean = false;
  export let isSelected: boolean = false;
  export let isHighlighted: boolean = false;
  /** Usernames this message `@mentions` (resolved from `message.mentioned_user_ids`
   * by the caller, which has the server's member list) -- only these get
   * highlighted in the rendered content, never an arbitrary "@word" that
   * merely looks like a mention. */
  export let mentionUsernames: string[] = [];

  $: mentionsMe = (message.mentioned_user_ids ?? []).includes(currentUserId);
  $: contentSegments = message.content ? splitMentionSegments(message.content, mentionUsernames) : [];

  const dispatch = createEventDispatcher<{
    select: string;
    userClicked: string;
    toggleReaction: { messageId: string; emoji: string };
    pin: Message;
    pinVisibility: Message;
    lock: Message;
    hide: Message;
    unhide: Message;
    delete: Message;
    edit: { message: Message; content: string };
  }>();

  let editing = false;
  let draft = '';
  let editor: HTMLTextAreaElement;

  async function startEdit() {
    draft = message.content ?? '';
    editing = true;
    await tick();
    editor?.focus();
    editor?.setSelectionRange(draft.length, draft.length);
  }

  function saveEdit() {
    if (draft !== message.content) dispatch('edit', { message, content: draft });
    editing = false;
  }

  // Enter saves, Shift+Enter adds a line, Escape cancels.
  function onEditorKey(e: KeyboardEvent) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      saveEdit();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      editing = false;
    }
  }

  let pickerOpen = false;

  $: isOwn = message.user_id === currentUserId;
  $: canDelete = (isOwn || canModerate) && !message.is_locked;
  $: reactions = message.reactions ?? [];

  function formatTime(dateString: string): string {
    const date = new Date(dateString);
    return date.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
  }

  const toolButton =
    'px-2 py-1 text-xs text-[#00aa00] hover:text-black hover:bg-[#00ff00] transition-colors terminal-glow';

  $: displayName = message.nickname || message.username;
</script>

{#if message.is_hidden}
  <!-- Hidden for this user only -->
  <div class="flex gap-3 px-4 py-1" data-message-id={message.id}>
    <div class="w-10 flex-shrink-0"></div>
    <div class="text-xs text-[#00aa00]/70 italic">
      Message from {displayName} hidden.
      <button
        type="button"
        class="ml-1 not-italic underline hover:text-[#00ff00]"
        on:click={() => dispatch('unhide', message)}
      >Show</button>
    </div>
  </div>
{:else}
<div
  class="group relative flex gap-3 px-4 py-2 hover:bg-[rgba(0,255,0,0.05)] transition-colors {isHighlighted ? 'bg-[rgba(0,255,0,0.1)] border-l-2 border-[#00ff00]' : mentionsMe ? 'bg-[rgba(255,204,0,0.08)] border-l-2 border-[#ffcc00]' : ''} {message.is_pinned ? 'border-l-2 border-[#00aa00]' : ''}"
  data-message-id={message.id}
>
  <!-- Selection Checkbox -->
  {#if selectionMode}
    <div class="flex items-center pt-1">
      <input
        type="checkbox"
        class="w-4 h-4 accent-[#00ff00] cursor-pointer"
        checked={isSelected}
        on:change={() => dispatch('select', message.id)}
      />
    </div>
  {/if}

  <!-- Avatar (only on the first message of a run from the same user) -->
  {#if showHeader}
    <button
      type="button"
      class="flex-shrink-0 hover:opacity-80 transition-opacity"
      on:click={() => dispatch('userClicked', message.user_id)}
      aria-label="View {displayName}'s profile"
    >
      <Avatar
        url={message.avatar_url}
        label={message.username}
        rounded
        className="w-10 h-10 border-2 border-[#00ff00] font-bold text-sm bg-black text-[#00ff00]"
      />
    </button>
  {:else}
    <div class="w-10 flex-shrink-0"></div>
  {/if}

  <div class="flex-1 min-w-0">
    {#if showHeader}
      <div class="flex items-baseline gap-2 mb-1">
        <button
          type="button"
          class="font-bold text-[#00ff00] hover:underline terminal-glow"
          on:click={() => dispatch('userClicked', message.user_id)}
        >
          {displayName}
        </button>
        <span class="text-xs text-[#00aa00]">{formatTime(message.created_at)}</span>
        {#if message.is_edited}
          <span class="text-[10px] text-[#00aa00] italic">(edited)</span>
        {/if}
      </div>
    {/if}

    {#if message.is_pinned || message.is_locked}
      <div class="flex gap-2 mb-1 text-[10px] uppercase tracking-wider text-[#00aa00]">
        {#if message.is_pinned}<span title="Pinned">📌 Pinned</span>{/if}
        {#if message.is_pinned && message.pin_plaintext_content}
          <span
            class="text-[#ffaa00]"
            title="A moderator made this pinned message's content readable on the server, so anyone who can view this channel can read it -- not just devices it was originally encrypted for."
          >⚠ Revealed by a moderator</span>
        {/if}
        {#if message.is_locked}<span title="Locked: can't be deleted until a moderator unlocks it">🔒 Locked</span>{/if}
      </div>
    {/if}

    {#if editing}
      <textarea
        bind:this={editor}
        bind:value={draft}
        on:keydown={onEditorKey}
        rows={Math.min(8, draft.split('\n').length + 1)}
        maxlength="4000"
        aria-label="Edit message"
        class="w-full bg-[#0a0e0a] border border-[#00ff00] px-2 py-1 text-sm text-[#00ff00] focus:outline-none resize-y"
      ></textarea>
      <div class="text-[10px] text-[#00aa00] mt-1">
        Enter to <button type="button" class="underline hover:text-[#00ff00]" on:click={saveEdit}>save</button>
        · Esc to <button type="button" class="underline hover:text-[#00ff00]" on:click={() => (editing = false)}>cancel</button>
      </div>
    {:else if message.content}
      <div
        class="text-sm whitespace-pre-wrap break-words {message.revealed_fallback ? 'text-[#ffaa00]' : 'text-[#00ff00]'}"
        title={message.revealed_fallback ? "This device has no decryption key for this message -- showing the moderator-revealed copy instead" : undefined}
      >
        {#each contentSegments as segment}{#if segment.isMention}<span class="bg-[#00ff00]/20 text-[#00ff00] font-semibold rounded px-0.5">{segment.text}</span>{:else}{segment.text}{/if}{/each}{#if message.is_edited && !showHeader}<span class="ml-1 text-[10px] text-[#00aa00] italic">(edited)</span>{/if}
      </div>
    {/if}

      <!-- Attachment Display -->
      {#if message.attachment_url}
        <div class="mt-2">
          {#if message.attachment_mime_type && message.attachment_mime_type.startsWith('image/')}
            <!-- Display Images: wrapped in a link rather than an on:click on the
                 <img> itself, so opening it full-size is reachable by keyboard
                 and screen readers too, not just a mouse click. -->
            <a href={fileUrl(message.attachment_url)} target="_blank" rel="noopener noreferrer">
              <img
                src={fileUrl(message.attachment_url)}
                alt={message.attachment_filename || 'Image attachment'}
                class="max-w-sm max-h-80 rounded border border-[#00ff00] cursor-pointer hover:opacity-80 transition-opacity"
              />
            </a>
          {:else if message.attachment_mime_type && message.attachment_mime_type.startsWith('video/')}
            <!-- Display Videos -->
            <video controls class="max-w-sm max-h-80 rounded border border-[#00ff00]">
              <source src={fileUrl(message.attachment_url)} type={message.attachment_mime_type} />
              <!-- No caption track is generated for user-uploaded videos; an
                   empty captions track at least satisfies screen readers that
                   check for one, rather than silently having none. -->
              <track kind="captions" />
              Your browser does not support the video tag.
            </video>
          {:else}
            <!-- Display Other Files as Download Links -->
            <a 
              href={fileUrl(message.attachment_url)} 
              target="_blank"
              class="inline-flex items-center gap-2 px-3 py-2 bg-[#0a0e0a] border border-[#00ff00] text-[#00ff00] hover:bg-[#00ff00] hover:text-black transition-all terminal-glow rounded"
            >
              📎 {message.attachment_filename || 'Download File'}
              {#if message.attachment_size}
                <span class="text-xs text-[#00aa00]">({(message.attachment_size / 1024).toFixed(1)} KB)</span>
              {/if}
            </a>
          {/if}
        </div>
      {:else if message.attachment_evicted}
        <div
          class="mt-2 inline-flex items-center gap-2 px-3 py-2 bg-[#0a0e0a] border border-[#ffaa00] text-[#ffaa00] text-xs rounded"
          title="The server automatically removes the oldest unpinned attachment when it's running low on storage space. Pin a message to protect its attachment from this."
        >
          📎 Attachment removed to free up server storage space
        </div>
      {/if}

    <!-- Reactions: click a chip to add or remove your reaction -->
    {#if reactions.length > 0}
      <div class="flex flex-wrap gap-1 mt-2">
        {#each reactions as reaction (reaction.emoji)}
          {@const mine = reaction.user_ids.includes(currentUserId)}
          <button
            type="button"
            class="px-2 py-0.5 text-xs border rounded flex items-center gap-1 transition-colors {mine ? 'border-[#00ff00] bg-[rgba(0,255,0,0.15)] text-[#00ff00]' : 'border-[#00aa00]/50 text-[#00aa00] hover:border-[#00ff00]'}"
            title={mine ? 'Remove your reaction' : 'React with ' + reaction.emoji}
            on:click={() => dispatch('toggleReaction', { messageId: message.id, emoji: reaction.emoji })}
          >
            <span class="text-sm">{reaction.emoji}</span>
            <span>{reaction.count}</span>
          </button>
        {/each}
      </div>
    {/if}
  </div>

  <!-- Hover toolbar -->
  {#if !selectionMode && !editing}
    <div
      class="absolute -top-3 right-4 flex items-center bg-black border border-[#00ff00] shadow-[0_0_10px_rgba(0,255,0,0.3)] transition-opacity {pickerOpen ? 'opacity-100' : 'opacity-0 group-hover:opacity-100 focus-within:opacity-100'}"
    >
      <ReactionPicker
        on:openchange={(e) => (pickerOpen = e.detail)}
        on:select={(e) => dispatch('toggleReaction', { messageId: message.id, emoji: e.detail })}
      />
      {#if isOwn && !message.is_encrypted}
        <button type="button" class={toolButton} title="Edit your message" on:click={startEdit}>Edit</button>
      {/if}
      {#if canModerate}
        <button type="button" class={toolButton} title={message.is_pinned ? 'Unpin' : 'Pin'} on:click={() => dispatch('pin', message)}>
          {message.is_pinned ? 'Unpin' : 'Pin'}
        </button>
        {#if message.is_pinned && message.is_encrypted}
          <button
            type="button"
            class={toolButton}
            title={message.pin_plaintext_content
              ? "Unreveal: go back to encrypted-only, so a member who joins later can't read this"
              : 'Reveal: store a readable copy on the server so a member who joins later can still read this pinned message'}
            on:click={() => dispatch('pinVisibility', message)}
          >
            {message.pin_plaintext_content ? 'Unreveal' : 'Reveal'}
          </button>
        {/if}
        <button type="button" class={toolButton} title={message.is_locked ? 'Unlock: allow deleting again' : 'Lock: prevent deleting'} on:click={() => dispatch('lock', message)}>
          {message.is_locked ? 'Unlock' : 'Lock'}
        </button>
      {/if}
      <button type="button" class={toolButton} title="Hide this message for you only" on:click={() => dispatch('hide', message)}>
        Hide
      </button>
      {#if isOwn || canModerate}
        <button
          type="button"
          class="px-2 py-1 text-xs transition-colors {canDelete ? 'text-red-500 hover:text-black hover:bg-red-500' : 'text-red-500/40 cursor-not-allowed'}"
          title={canDelete ? 'Delete' : 'Locked messages can\'t be deleted'}
          disabled={!canDelete}
          on:click={() => dispatch('delete', message)}
        >
          Delete
        </button>
      {/if}
    </div>
  {/if}
</div>
{/if}
