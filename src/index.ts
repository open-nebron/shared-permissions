export const PermissionBits = {
  VIEW_CHANNELS: 1n << 0n,
  VIEW_CHANNEL: 1n << 0n,
  MANAGE_CHANNELS: 1n << 1n,
  MANAGE_ROLES: 1n << 2n,
  MANAGE_SPACE: 1n << 3n,
  KICK_MEMBERS: 1n << 4n,
  BAN_MEMBERS: 1n << 5n,
  CREATE_INVITES: 1n << 6n,
  ADMINISTRATOR: 1n << 7n,
  SEND_MESSAGES: 1n << 8n,
  MANAGE_MESSAGES: 1n << 9n,
  EMBED_LINKS: 1n << 10n,
  ATTACH_FILES: 1n << 11n,
  READ_HISTORY: 1n << 12n,
  MENTION_EVERYONE: 1n << 13n,
  ADD_REACTIONS: 1n << 14n,
  CONNECT: 1n << 15n,
  SPEAK: 1n << 16n,
  VIDEO: 1n << 17n,
  MUTE_MEMBERS: 1n << 18n,
  DEAFEN_MEMBERS: 1n << 19n,
  MANAGE_NICKNAMES: 1n << 20n,
} as const;

export type PermissionValue = bigint | string | number;

export const ALL_PERMISSIONS: bigint = Object.values(PermissionBits).reduce(
  (acc, bit) => acc | bit,
  0n
);

export const DEFAULT_EVERYONE_PERMISSIONS: bigint =
  PermissionBits.VIEW_CHANNEL |
  PermissionBits.CREATE_INVITES |
  PermissionBits.SEND_MESSAGES |
  PermissionBits.EMBED_LINKS |
  PermissionBits.ATTACH_FILES |
  PermissionBits.READ_HISTORY |
  PermissionBits.ADD_REACTIONS |
  PermissionBits.CONNECT |
  PermissionBits.SPEAK |
  PermissionBits.VIDEO;

export interface RolePermissionInput {
  id?: string;
  permissions: PermissionValue;
  isDefault?: boolean;
}

export interface ChannelOverrideInput {
  targetType?: 'role' | 'member';
  targetId?: string;
  isDefault?: boolean;
  allow: PermissionValue;
  deny: PermissionValue;
}

export interface ResolvePermissionsInput {
  isOwner: boolean;
  roles: RolePermissionInput[];
  channelOverridesByRole?: ChannelOverrideInput[];
  channelOverridesByMember?: ChannelOverrideInput | ChannelOverrideInput[] | null;
  memberOverride?: ChannelOverrideInput | null;
}

export function parsePermissions(value: PermissionValue | null | undefined): bigint {
  if (value === null || value === undefined || value === '') {
    return 0n;
  }
  if (typeof value === 'bigint') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0) {
      throw new RangeError(`Invalid numeric permission bitfield: ${value}`);
    }
    return BigInt(Math.trunc(value));
  }
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new RangeError(`Invalid string permission bitfield: "${value}"`);
  }
  return BigInt(trimmed);
}

export function serializePermissions(perms: bigint): string {
  return (perms < 0n ? 0n : perms).toString(10);
}

/**
 * Resolves effective permissions for a member in a space or specific channel.
 * Precedence mirrors Discord:
 * 1. Space owner always has ALL_PERMISSIONS.
 * 2. Base role permissions are OR'd across @everyone + assigned roles.
 * 3. ADMINISTRATOR on any role grants ALL_PERMISSIONS and bypasses channel denies.
 * 4. Channel overwrites apply in strict tier order:
 *    a. @everyone role overwrite (if isDefault is set in channelOverridesByRole)
 *    b. Other role overwrites (combined OR across role allows & role denies; allow overrides deny within same tier)
 *    c. Member-specific overwrite (highest priority override)
 */
export function resolvePermissions(input: ResolvePermissionsInput): bigint {
  if (input.isOwner) {
    return ALL_PERMISSIONS;
  }

  let base = 0n;
  for (const role of input.roles) {
    base |= parsePermissions(role.permissions);
  }

  if ((base & PermissionBits.ADMINISTRATOR) !== 0n) {
    return ALL_PERMISSIONS;
  }

  let effective = base;

  // Apply @everyone channel overwrite first if explicitly marked isDefault
  const roleOverrides = input.channelOverridesByRole ?? [];
  const defaultOverrides = roleOverrides.filter((o) => o.isDefault);
  const specificRoleOverrides = roleOverrides.filter((o) => !o.isDefault);

  if (defaultOverrides.length > 0) {
    let defaultDeny = 0n;
    let defaultAllow = 0n;
    for (const o of defaultOverrides) {
      defaultDeny |= parsePermissions(o.deny);
      defaultAllow |= parsePermissions(o.allow);
    }
    effective = (effective & ~defaultDeny) | defaultAllow;
  }

  if (specificRoleOverrides.length > 0) {
    let roleDeny = 0n;
    let roleAllow = 0n;
    for (const o of specificRoleOverrides) {
      roleDeny |= parsePermissions(o.deny);
      roleAllow |= parsePermissions(o.allow);
    }
    effective = (effective & ~roleDeny) | roleAllow;
  }

  const memberOverrides: ChannelOverrideInput[] = [];
  if (input.channelOverridesByMember) {
    if (Array.isArray(input.channelOverridesByMember)) {
      memberOverrides.push(...input.channelOverridesByMember);
    } else {
      memberOverrides.push(input.channelOverridesByMember);
    }
  }
  if (input.memberOverride) {
    memberOverrides.push(input.memberOverride);
  }

  if (memberOverrides.length > 0) {
    let memberDeny = 0n;
    let memberAllow = 0n;
    for (const o of memberOverrides) {
      memberDeny |= parsePermissions(o.deny);
      memberAllow |= parsePermissions(o.allow);
    }
    effective = (effective & ~memberDeny) | memberAllow;
  }

  return effective;
}

export function hasPermission(perms: PermissionValue, bit: bigint): boolean {
  const value = parsePermissions(perms);
  if ((value & PermissionBits.ADMINISTRATOR) !== 0n) {
    return true;
  }
  return (value & bit) === bit;
}

export function hasAnyPermission(perms: PermissionValue, mask: bigint): boolean {
  const value = parsePermissions(perms);
  if ((value & PermissionBits.ADMINISTRATOR) !== 0n) {
    return true;
  }
  return (value & mask) !== 0n;
}

export function isAdministrator(perms: PermissionValue): boolean {
  return (parsePermissions(perms) & PermissionBits.ADMINISTRATOR) !== 0n;
}

export function canView(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.VIEW_CHANNEL);
}

export function canSend(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.SEND_MESSAGES);
}

export function canReadHistory(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.READ_HISTORY);
}

export function canEmbedLinks(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.EMBED_LINKS);
}

export function canAttachFiles(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.ATTACH_FILES);
}

export function canMentionEveryone(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.MENTION_EVERYONE);
}

export function canAddReactions(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.ADD_REACTIONS);
}

export function canManageMessages(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.MANAGE_MESSAGES);
}

export function canManageChannels(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.MANAGE_CHANNELS);
}

export function canManageRoles(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.MANAGE_ROLES);
}

export function canManageSpace(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.MANAGE_SPACE);
}

export function canCreateInvites(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.CREATE_INVITES);
}

export function canConnectVoice(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.CONNECT);
}

export function canSpeak(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.SPEAK);
}

export function canVideo(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.VIDEO);
}

export function canManageNicknames(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.MANAGE_NICKNAMES);
}

export function canMuteMembers(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.MUTE_MEMBERS);
}

export function canDeafenMembers(perms: PermissionValue): boolean {
  return hasPermission(perms, PermissionBits.DEAFEN_MEMBERS);
}

export function canModerate(perms: PermissionValue): boolean {
  return hasAnyPermission(
    perms,
    PermissionBits.KICK_MEMBERS |
      PermissionBits.BAN_MEMBERS |
      PermissionBits.MANAGE_MESSAGES |
      PermissionBits.MUTE_MEMBERS |
      PermissionBits.DEAFEN_MEMBERS
  );
}
