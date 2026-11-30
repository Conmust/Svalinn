<!--
  Copyright © 2026 Trevor Mustatia. All rights reserved.
  Proprietary and confidential. Unauthorized copying, modification,
  distribution, or use of this file, via any medium, is strictly
  prohibited without prior written permission. See the repository's
  LICENSE file for the full terms.
-->

<script lang="ts">
  import { onMount, onDestroy, createEventDispatcher } from 'svelte';
  import { getAuthHeaders, apiFetch, apiBase } from '../lib/api';
  import { wsClient } from '../lib/websocket';
  import { fetchUserProfile, setMyNickname, adminSetNickname, type UserProfile } from '../lib/users';
  import { listRoles, assignRole, unassignRole, myServerPermissions, type Role } from '../lib/roles';
  import PatronBadge from './PatronBadge.svelte';
  import BetaBadge from './BetaBadge.svelte';
  import UserProfileModal from './UserProfileModal.svelte';
  import Avatar from './Avatar.svelte';

  export let serverId: string | null = null;
  export let currentUser: any = null;

  const dispatch = createEventDispatcher();

  interface Member {
    id: string;
    username: string;
    nickname: string | null;
    is_online: boolean;
    status: string;
    role: string;
    is_owner: boolean;
    is_site_owner: boolean;
    patron_tier: string;
    avatar_url?: string | null;
    badge_emblem?: string | null;
    has_beta_badge?: boolean;
    /** Custom (non-default) role ids this member currently holds. */
    role_ids: string[];
  }

  /** What to actually show: the nickname set in this server, or the username. */
  function displayName(m: Member): string {
    return m.nickname || m.username;
  }

  let members: Member[] = [];
  let loading = true;
  let myRank = 1;

  // Viewing a member's profile (read-only; separate from the Manage dialog).
  let viewingProfile: UserProfile | null = null;
  let profileError = '';
  // Guards against a slower earlier request clobbering a faster later one
  // if someone clicks two different members in quick succession -- only the
  // most recently issued request is allowed to apply its result.
  let profileRequestId = 0;

  async function openProfile(member: Member) {
    const requestId = ++profileRequestId;
    profileError = '';
    try {
      const profile = await fetchUserProfile(member.id, serverId ?? undefined);
      if (requestId === profileRequestId) viewingProfile = profile;
    } catch (err: any) {
      if (requestId === profileRequestId) profileError = err.message || 'Failed to load profile';
    }
  }

  // owner > admin > moderator > member; you can only act on lower ranks.
  function rankOf(m: Member): number {
    if (m.is_site_owner) return 5;
    if (m.is_owner || m.role === 'owner') return 4;
    return m.role === 'admin' ? 3 : m.role === 'moderator' ? 2 : 1;
  }
  function roleLabel(m: Member): string {
    if (m.is_site_owner) return 'Site owner';
    return m.is_owner ? 'Owner' : m.role;
  }
  $: canActOn = (m: Member) => myRank >= 2 && m.id !== currentUser?.id && rankOf(m) < myRank;

  // Manage-member dialog: role, kick, ban, transfer ownership.
  let isServerOwner = false;
  let managing: Member | null = null;
  let mode: 'menu' | 'kick' | 'ban' | 'transfer' = 'menu';
  let newRole = 'member';
  let banReason = '';
  let transferPassword = '';
  let actionError = '';
  let actionBusy = false;

  // Roles you can give: strictly below your own rank.
  $: assignableRoles = [
    { value: 'member', label: 'Member', rank: 1 },
    { value: 'moderator', label: 'Moderator', rank: 2 },
    { value: 'admin', label: 'Admin', rank: 3 },
  ].filter(r => r.rank < myRank);
  $: canChangeRoles = myRank >= 3;
  $: canTransfer = isServerOwner || myRank >= 5;

  // Custom (per-server) roles, separate from the simple owner/admin/
  // moderator/member rank above -- see lib/roles.ts and migration 0036.
  let roles: Role[] = [];
  let myPermissions: string[] = [];
  $: canManageCustomRoles = myPermissions.includes('administrator') || myPermissions.includes('manage_roles');
  // Same owner bypass as `canTransfer`: the server/site owner can assign any
  // role; anyone else (even with manage_roles) can only assign a role ranked
  // strictly below the highest custom role they themselves hold -- mirrors
  // require_role_management/require_below_actor_rank in roles.rs.
  $: isOwnerBypass = isServerOwner || myRank >= 5;
  $: myMaxRolePosition = (() => {
    const me = members.find(m => m.id === currentUser?.id);
    if (!me || !me.role_ids?.length) return -1;
    return Math.max(-1, ...roles.filter(r => me.role_ids.includes(r.id)).map(r => r.position));
  })();
  $: assignableCustomRoles = roles.filter(r => !r.is_default && (isOwnerBypass || r.position < myMaxRolePosition));

  // Dedicated handler, not an inline `as HTMLInputElement` cast in the
  // template -- svelte-check's parser chokes on an inline cast there (see
  // the same fix already applied to handleFileChange in ServerSettings.svelte).
  function handleCustomRoleChange(e: Event, role: Role) {
    const checked = (e.target as HTMLInputElement).checked;
    toggleCustomRole(role, checked);
  }

  async function toggleCustomRole(role: Role, checked: boolean) {
    if (!managing || !serverId) return;
    const target = managing;
    actionBusy = true;
    actionError = '';
    try {
      if (checked) await assignRole(serverId, target.id, role.id);
      else await unassignRole(serverId, target.id, role.id);
      const currentRoleIds = target.role_ids ?? [];
      const roleIds = checked ? [...currentRoleIds, role.id] : currentRoleIds.filter(id => id !== role.id);
      members = members.map(x => (x.id === target.id ? { ...x, role_ids: roleIds } : x));
      managing = { ...target, role_ids: roleIds };
    } catch (e: any) {
      actionError = e.message || 'Failed to update roles';
    } finally {
      actionBusy = false;
    }
  }

  function openManage(member: Member) {
    managing = member;
    mode = 'menu';
    newRole = member.role === 'owner' ? 'admin' : member.role;
    banReason = transferPassword = actionError = '';
  }

  // Nickname editor: reused for both self-service (any member, their own
  // nickname) and the admin-override case (opened from the Manage dialog).
  let nicknameTarget: Member | null = null;
  let nicknameValue = '';
  let nicknameError = '';
  let nicknameBusy = false;

  function openNicknameEditor(member: Member) {
    managing = null;
    nicknameTarget = member;
    nicknameValue = member.nickname ?? '';
    nicknameError = '';
  }

  async function saveNickname() {
    if (!nicknameTarget || !serverId) return;
    const target = nicknameTarget;
    const isSelf = target.id === currentUser?.id;
    nicknameBusy = true;
    nicknameError = '';
    try {
      const trimmed = nicknameValue.trim() || null;
      const result = isSelf
        ? await setMyNickname(serverId, trimmed)
        : await adminSetNickname(serverId, target.id, trimmed);
      members = members.map(m => (m.id === target.id ? { ...m, nickname: result } : m));
      nicknameTarget = null;
    } catch (err: any) {
      nicknameError = err.message || 'Failed to update nickname';
    } finally {
      nicknameBusy = false;
    }
  }

  async function act(request: () => Promise<Response>, onSuccess: () => void) {
    actionBusy = true;
    actionError = '';
    try {
      const res = await request();
      if (res.ok) {
        onSuccess();
        managing = null;
      } else {
        actionError = (await res.json().catch(() => ({}))).error || 'Something went wrong';
      }
    } catch (e: any) {
      actionError = e.message || 'Network error';
    } finally {
      actionBusy = false;
    }
  }

  const base = () => `${apiBase()}/api/v1/servers/${serverId}`;
  const json = (method: string, body: unknown) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

  function saveRole() {
    const m = managing!;
    act(() => apiFetch(`${base()}/members/${m.id}/role`, json('PATCH', { role: newRole })),
      () => (members = members.map(x => (x.id === m.id ? { ...x, role: newRole } : x))));
  }
  function kick() {
    const m = managing!;
    act(() => apiFetch(`${base()}/members/${m.id}`, { method: 'DELETE' }),
      () => (members = members.filter(x => x.id !== m.id)));
  }
  function ban() {
    const m = managing!;
    act(() => apiFetch(`${base()}/bans`, json('POST', { user_id: m.id, reason: banReason.trim() || null })),
      () => (members = members.filter(x => x.id !== m.id)));
  }
  function transfer() {
    const m = managing!;
    act(() => apiFetch(`${base()}/transfer`, json('POST', { user_id: m.id, current_password: transferPassword })),
      () => { if (serverId) { loadMembers(serverId); loadMyRank(serverId); } });
  }

  async function loadMyRank(id: string) {
    try {
      const res = await apiFetch(`${apiBase()}/api/v1/servers/${id}/role`);
      if (res.ok) {
        const role = await res.json();
        myRank = role.rank ?? 1;
        isServerOwner = !!role.is_owner;
      }
    } catch {
      myRank = 1;
    }
  }

  async function loadRoles(id: string) {
    try {
      roles = await listRoles(id);
    } catch {
      roles = [];
    }
  }

  async function loadMyPermissions(id: string) {
    try {
      myPermissions = await myServerPermissions(id);
    } catch {
      myPermissions = [];
    }
  }

  const statusOrder = ['online', 'idle', 'busy', 'away', 'invisible', 'offline'];

  const statusConfig = {
    online: { label: 'Online', color: '#00ff00', glow: '0 0 8px #00ff00' },
    idle: { label: 'Idle', color: '#ffaa00', glow: '0 0 8px #ffaa00' },
    busy: { label: 'Busy', color: '#ff0000', glow: '0 0 8px #ff0000' },
    away: { label: 'Away', color: '#ff6600', glow: '0 0 8px #ff6600' },
    invisible: { label: 'Invisible', color: '#666666', glow: '0 0 8px #666666' },
    offline: { label: 'Offline', color: '#444444', glow: 'none' }
  };

  $: if (serverId) {
    loadMembers(serverId);
    loadMyRank(serverId);
    loadRoles(serverId);
    loadMyPermissions(serverId);
  }

  // Someone joined, left, was kicked, banned or had their role changed.
  function onMembershipChange(data: { server_id: string; user_id?: string }) {
    if (!serverId || data.server_id !== serverId) return;
    loadMembers(serverId);
    if (data.user_id === currentUser?.id) loadMyRank(serverId);
  }

  // Someone came online, went offline or changed status.
  function onPresence(data: { user_id: string; status: string }) {
    members = members.map(m =>
      m.id === data.user_id ? { ...m, status: data.status, is_online: data.status !== 'offline' } : m
    );
  }

  // A custom role was created, edited or deleted -- refresh the role list
  // (names, colors, positions) so e.g. an open Manage dialog's checkbox
  // list stays in sync with someone else's change in Server Settings.
  function onRoleChange(data: { server_id: string }) {
    if (!serverId || data.server_id !== serverId) return;
    loadRoles(serverId);
  }

  // A member's custom roles were assigned/unassigned (by anyone, from
  // anywhere) -- refresh the member list so role_ids stays accurate.
  function onMemberRoleChange(data: { server_id: string }) {
    if (!serverId || data.server_id !== serverId) return;
    loadMembers(serverId);
    if (data.server_id === serverId) loadMyPermissions(serverId);
  }

  onMount(() => {
    wsClient.connect();
    wsClient.on('presence_updated', onPresence);
    wsClient.on('member_joined', onMembershipChange);
    wsClient.on('member_left', onMembershipChange);
    wsClient.on('member_updated', onMembershipChange);
    wsClient.on('role_created', onRoleChange);
    wsClient.on('role_updated', onRoleChange);
    wsClient.on('role_deleted', onRoleChange);
    wsClient.on('member_role_assigned', onMemberRoleChange);
    wsClient.on('member_role_unassigned', onMemberRoleChange);
  });

  onDestroy(() => {
    wsClient.off('presence_updated', onPresence);
    wsClient.off('member_joined', onMembershipChange);
    wsClient.off('member_left', onMembershipChange);
    wsClient.off('member_updated', onMembershipChange);
    wsClient.off('role_created', onRoleChange);
    wsClient.off('role_updated', onRoleChange);
    wsClient.off('role_deleted', onRoleChange);
    wsClient.off('member_role_assigned', onMemberRoleChange);
    wsClient.off('member_role_unassigned', onMemberRoleChange);
  });

  $: groupedMembers = statusOrder.map(status => ({
    status,
    config: statusConfig[status as keyof typeof statusConfig],
    members: members.filter(m => m.status === status)
  })).filter(group => group.members.length > 0);

  async function loadMembers(id: string) {
    loading = members.length === 0;
    try {
      const response = await apiFetch(`${apiBase()}/api/v1/servers/${id}/members`, {
        headers: getAuthHeaders(),
      });
      if (response.ok) {
        const data: Member[] = await response.json();
        // Defensive: a server that hasn't picked up the `role_ids` column
        // yet (stale process, old deploy) would otherwise omit the field
        // entirely, crashing the custom-roles checkboxes below on
        // `undefined.includes(...)`. Normalize so it's always an array.
        members = data.map(m => ({ ...m, role_ids: m.role_ids ?? [] }));
      }
    } catch (e) {
      console.error('Failed to load members:', e);
    } finally {
      loading = false;
    }
  }
</script>

<aside class="w-full md:w-60 bg-[#0a0e0a] border-l-2 border-[#00ff00] flex flex-col h-full shadow-[-10px_0_30px_rgba(0,255,0,0.2)]">
  <!-- Header -->
  <div class="p-4 border-b-2 border-[#00ff00] flex items-center gap-2">
    <!-- Mobile only: roster is its own full-screen pane there (see
         App.svelte), so it needs its own way back to the chat. -->
    <button
      type="button"
      class="md:hidden px-2 py-1 -ml-1 border border-[#00ff00] text-[#00ff00] text-xs hover:bg-[#00ff00] hover:text-black transition-all terminal-glow"
      aria-label="Back to chat"
      on:click={() => dispatch('close')}
    >
      ←
    </button>
    <h3 class="text-xs font-semibold text-[#00aa00] uppercase tracking-widest terminal-glow">
      {'>'} Members — {members.length}
    </h3>
  </div>

  <div class="flex-1 overflow-y-auto p-2 custom-scrollbar">
    {#if loading}
      <div class="flex items-center justify-center py-8">
        <div class="animate-pulse border-2 border-[#00ff00] w-6 h-6"></div>
      </div>
    {:else if members.length === 0}
      <div class="text-center text-[#00aa00] text-sm py-8 px-4 terminal-glow">
        {'>'} No members found
      </div>
    {:else}
      {#each groupedMembers as group}
        <!-- Status Section Header -->
        <div class="px-2 py-2 mt-3 mb-1">
          <h4 class="text-xs font-semibold uppercase tracking-wider terminal-glow" style="color: {group.config.color};">
            {'>'} {group.config.label} — {group.members.length}
          </h4>
        </div>

        <!-- Members in this status -->
        {#each group.members as member}
          <div
            class="group flex items-center gap-3 px-2 py-2 rounded hover:bg-[rgba(0,255,0,0.05)] transition-colors cursor-pointer"
            role="button"
            tabindex="0"
            aria-label="View {member.username}'s profile"
            on:click={() => openProfile(member)}
            on:keydown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), openProfile(member))}
          >
            <div class="relative">
              <Avatar
                url={member.avatar_url}
                label={member.username}
                className="w-8 h-8 border-2 border-[#00ff00] font-bold text-sm terminal-glow"
              />

              <!-- Status Indicator -->
              <div
                class="absolute bottom-0 right-0 w-3 h-3 border-2 border-[#0a0e0a] rounded-full"
                style="background-color: {group.config.color}; box-shadow: {group.config.glow};"
              ></div>
            </div>

            <div class="flex-1 min-w-0 flex items-center gap-1">
              <div class="text-sm font-medium text-[#00ff00] truncate terminal-glow">
                {displayName(member)}
              </div>
              {#if (member.patron_tier && member.patron_tier !== 'free') || member.is_site_owner}
                <PatronBadge tier={member.patron_tier} emblem={member.badge_emblem} isSiteOwner={member.is_site_owner} size="small" />
              {/if}
              {#if member.has_beta_badge}
                <BetaBadge size="small" />
              {/if}
              {#if member.id === currentUser?.id}
                <button
                  type="button"
                  class="hidden group-hover:inline text-[10px] text-[#00aa00] hover:text-[#00ff00] underline flex-shrink-0"
                  aria-label="Set your nickname in this server"
                  on:click|stopPropagation={() => openNicknameEditor(member)}
                >✎</button>
              {/if}
            </div>

            <div class="flex items-center gap-2">
              <div class="text-xs text-[#00aa00] capitalize terminal-glow group-hover:hidden">
                {roleLabel(member)}
              </div>
              {#if canActOn(member)}
                <button type="button" class="hidden group-hover:block group-focus-within:block text-[10px] px-1.5 py-0.5 border border-[#00ff00] text-[#00ff00] hover:bg-[#00ff00] hover:text-black" aria-label="Manage {member.username}" on:click|stopPropagation={() => openManage(member)}>Manage</button>
              {:else}
                <div class="hidden group-hover:block text-xs text-[#00aa00] capitalize terminal-glow">{roleLabel(member)}</div>
              {/if}
            </div>
          </div>
        {/each}
      {/each}
    {/if}
  </div>

  {#if managing}
    {@const m = managing}
    <div class="fixed inset-0 z-[100] flex items-center justify-center bg-black/80" role="dialog" aria-modal="true" aria-labelledby="manage-title">
      <div class="w-[420px] max-w-[92vw] bg-black border-2 {mode === 'ban' || mode === 'transfer' ? 'border-red-500' : mode === 'kick' ? 'border-[#ffaa00]' : 'border-[#00ff00]'} p-6 space-y-4">
        <div class="flex items-center justify-between">
          <h3 id="manage-title" class="font-bold uppercase tracking-widest text-sm text-[#00ff00]">{'>'} {m.username}</h3>
          <span class="text-xs text-[#00aa00] capitalize">{roleLabel(m)}</span>
        </div>

        {#if mode === 'menu'}
          {#if canChangeRoles && assignableRoles.length > 0}
            <div class="flex items-end gap-2">
              <div class="flex-1">
                <label for="member-role" class="block text-xs text-[#00aa00] uppercase tracking-wider mb-1">Role</label>
                <select id="member-role" bind:value={newRole} class="w-full bg-[#0a0e0a] border border-[#00ff00] px-2 py-1.5 text-[#00ff00] text-sm">
                  {#each assignableRoles as r}<option value={r.value}>{r.label}</option>{/each}
                </select>
              </div>
              <button type="button" disabled={actionBusy || newRole === m.role} class="px-3 py-1.5 bg-[#00ff00] text-black text-sm font-bold disabled:opacity-40" on:click={saveRole}>Save role</button>
            </div>
          {/if}
          {#if canChangeRoles}
            <button type="button" class="w-full py-2 border border-[#00aa00] text-[#00aa00] text-sm hover:bg-[#00aa00]/10" on:click={() => openNicknameEditor(m)}>
              Set nickname{m.nickname ? ` (currently "${m.nickname}")` : ''}
            </button>
          {/if}
          {#if canManageCustomRoles && assignableCustomRoles.length > 0}
            <div>
              <div class="block text-xs text-[#00aa00] uppercase tracking-wider mb-1">Custom roles</div>
              <div class="space-y-1 max-h-32 overflow-y-auto pr-1 custom-scrollbar">
                {#each assignableCustomRoles as role (role.id)}
                  <label class="flex items-center gap-2 text-xs text-[#00ff00] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={(m.role_ids ?? []).includes(role.id)}
                      disabled={actionBusy}
                      on:change={(e) => handleCustomRoleChange(e, role)}
                      class="accent-[#00ff00]"
                    />
                    <span class="w-2 h-2 rounded-full flex-shrink-0" style="background-color: {role.color || '#99aab5'}"></span>
                    <span>{role.name}</span>
                  </label>
                {/each}
              </div>
            </div>
          {/if}
          <div class="grid grid-cols-2 gap-2">
            <button type="button" class="py-2 border border-[#ffaa00] text-[#ffaa00] text-sm hover:bg-[#ffaa00] hover:text-black" on:click={() => (mode = 'kick')}>Kick</button>
            <button type="button" class="py-2 border border-red-500 text-red-500 text-sm hover:bg-red-500 hover:text-black" on:click={() => (mode = 'ban')}>Ban</button>
          </div>
          {#if canTransfer && !m.is_owner}
            <button type="button" class="w-full py-2 border border-red-500/60 text-red-400 text-xs uppercase tracking-wider hover:bg-red-500 hover:text-black" on:click={() => (mode = 'transfer')}>Transfer ownership to {m.username}</button>
          {/if}
        {:else if mode === 'kick'}
          <p class="text-xs text-[#00aa00]">{m.username} will be removed from the server. They can rejoin with an invite.</p>
        {:else if mode === 'ban'}
          <p class="text-xs text-[#00aa00]">{m.username} will be removed and can't rejoin until the ban is lifted in Server Settings.</p>
          <div>
            <label for="ban-reason" class="block text-xs text-[#00aa00] uppercase tracking-wider mb-1">Reason (optional)</label>
            <input id="ban-reason" bind:value={banReason} maxlength="500" class="w-full bg-[#0a0e0a] border border-[#00ff00] px-3 py-2 text-[#00ff00] text-sm focus:outline-none" />
          </div>
        {:else if mode === 'transfer'}
          <p class="text-xs text-[#00aa00]">{m.username} will become the owner of this server. You'll stay on as an admin and can't undo this yourself.</p>
          <div>
            <label for="transfer-password" class="block text-xs text-[#00aa00] uppercase tracking-wider mb-1">Your password</label>
            <input id="transfer-password" type="password" bind:value={transferPassword} autocomplete="current-password" class="w-full bg-[#0a0e0a] border border-[#00ff00] px-3 py-2 text-[#00ff00] text-sm focus:outline-none" />
          </div>
        {/if}

        {#if actionError}<div class="text-xs text-red-500">{'>'} {actionError}</div>{/if}

        <div class="flex gap-2">
          <button type="button" class="flex-1 py-2 border border-[#00aa00] text-[#00aa00] text-sm hover:bg-[#00aa00]/10" on:click={() => (mode === 'menu' ? (managing = null) : (mode = 'menu'))}>
            {mode === 'menu' ? 'Close' : 'Back'}
          </button>
          {#if mode === 'kick'}
            <button type="button" disabled={actionBusy} class="flex-1 py-2 border-2 border-[#ffaa00] text-[#ffaa00] font-bold text-sm hover:bg-[#ffaa00] hover:text-black disabled:opacity-50" on:click={kick}>Kick</button>
          {:else if mode === 'ban'}
            <button type="button" disabled={actionBusy} class="flex-1 py-2 border-2 border-red-500 text-red-500 font-bold text-sm hover:bg-red-500 hover:text-black disabled:opacity-50" on:click={ban}>Ban</button>
          {:else if mode === 'transfer'}
            <button type="button" disabled={actionBusy || !transferPassword} class="flex-1 py-2 border-2 border-red-500 text-red-500 font-bold text-sm hover:bg-red-500 hover:text-black disabled:opacity-50" on:click={transfer}>Transfer</button>
          {/if}
        </div>
      </div>
    </div>
  {/if}

  {#if nicknameTarget}
    {@const isSelf = nicknameTarget.id === currentUser?.id}
    <div class="fixed inset-0 z-[100] flex items-center justify-center bg-black/80" role="dialog" aria-modal="true" aria-labelledby="nickname-title">
      <div class="w-[380px] max-w-[92vw] bg-black border-2 border-[#00ff00] p-6 space-y-4">
        <h3 id="nickname-title" class="font-bold uppercase tracking-widest text-sm text-[#00ff00]">
          {'>'} {isSelf ? 'Your nickname here' : `${nicknameTarget.username}'s nickname`}
        </h3>
        <p class="text-[11px] text-[#00aa00]">
          {isSelf
            ? 'Shown in this server instead of your username -- channel messages, the member list, and your profile here. Leave it blank to just use your username.'
            : `Sets how ${nicknameTarget.username} is shown in this server. Leave it blank to clear it back to their username.`}
        </p>
        <div>
          <label for="nickname-input" class="block text-xs text-[#00aa00] uppercase tracking-wider mb-1">Nickname</label>
          <input
            id="nickname-input"
            bind:value={nicknameValue}
            maxlength="64"
            placeholder={nicknameTarget.username}
            class="w-full bg-[#0a0e0a] border border-[#00ff00] px-3 py-2 text-[#00ff00] text-sm focus:outline-none"
            on:keydown={(e) => e.key === 'Enter' && saveNickname()}
          />
        </div>
        {#if nicknameError}<div class="text-xs text-red-500">{'>'} {nicknameError}</div>{/if}
        <div class="flex gap-2">
          <button type="button" class="flex-1 py-2 border border-[#00aa00] text-[#00aa00] text-sm hover:bg-[#00aa00]/10" disabled={nicknameBusy} on:click={() => (nicknameTarget = null)}>Cancel</button>
          <button type="button" class="flex-1 py-2 bg-[#00ff00] text-black font-bold text-sm disabled:opacity-50" disabled={nicknameBusy} on:click={saveNickname}>
            {nicknameBusy ? 'Saving...' : 'Save'}
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if profileError}
    <div class="fixed bottom-2 right-2 z-[150] px-3 py-2 bg-black border border-red-500 text-red-500 text-xs">
      {'>'} {profileError}
    </div>
  {/if}
  <UserProfileModal user={viewingProfile} on:close={() => (viewingProfile = null)} />
</aside>