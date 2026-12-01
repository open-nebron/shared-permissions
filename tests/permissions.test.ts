import { describe, it, expect } from 'vitest';
import {
  ALL_PERMISSIONS,
  DEFAULT_EVERYONE_PERMISSIONS,
  PermissionBits,
  canAddReactions,
  canConnectVoice,
  canManageChannels,
  canManageMessages,
  canManageNicknames,
  canManageRoles,
  canManageSpace,
  canModerate,
  canReadHistory,
  canSend,
  canSpeak,
  canVideo,
  canView,
  hasPermission,
  isAdministrator,
  parsePermissions,
  resolvePermissions,
  serializePermissions,
} from '../src/index.js';

describe('@nebron/permissions', () => {
  it('owner always receives ALL_PERMISSIONS even with zero roles and explicit channel denies', () => {
    const perms = resolvePermissions({
      isOwner: true,
      roles: [],
      channelOverridesByRole: [
        { allow: 0n, deny: ALL_PERMISSIONS },
      ],
      memberOverride: { allow: 0n, deny: ALL_PERMISSIONS },
    });

    expect(perms).toBe(ALL_PERMISSIONS);
    expect(isAdministrator(perms)).toBe(true);
    expect(canView(perms)).toBe(true);
    expect(canSend(perms)).toBe(true);
    expect(canConnectVoice(perms)).toBe(true);
    expect(canManageSpace(perms)).toBe(true);
  });

  it('ADMINISTRATOR grants ALL_PERMISSIONS and bypasses all channel denies', () => {
    const perms = resolvePermissions({
      isOwner: false,
      roles: [{ permissions: PermissionBits.ADMINISTRATOR }],
      channelOverridesByRole: [{ allow: 0n, deny: PermissionBits.VIEW_CHANNEL | PermissionBits.SEND_MESSAGES }],
      memberOverride: { allow: 0n, deny: PermissionBits.CONNECT },
    });

    expect(perms).toBe(ALL_PERMISSIONS);
    expect(canView(perms)).toBe(true);
    expect(canSend(perms)).toBe(true);
    expect(canConnectVoice(perms)).toBe(true);
  });

  it('merges base role permissions via bitwise OR', () => {
    const perms = resolvePermissions({
      isOwner: false,
      roles: [
        { permissions: PermissionBits.VIEW_CHANNEL, isDefault: true },
        { permissions: PermissionBits.SEND_MESSAGES | PermissionBits.READ_HISTORY },
      ],
    });

    expect(canView(perms)).toBe(true);
    expect(canSend(perms)).toBe(true);
    expect(canReadHistory(perms)).toBe(true);
    expect(canManageChannels(perms)).toBe(false);
    expect(canModerate(perms)).toBe(false);
  });

  it('applies override precedence: @everyone override < specific role overrides < member override', () => {
    const perms = resolvePermissions({
      isOwner: false,
      roles: [
        { permissions: DEFAULT_EVERYONE_PERMISSIONS, isDefault: true },
        { id: 'mod', permissions: PermissionBits.MANAGE_MESSAGES },
      ],
      channelOverridesByRole: [
        { isDefault: true, allow: 0n, deny: PermissionBits.SEND_MESSAGES | PermissionBits.VIEW_CHANNEL },
        { allow: PermissionBits.VIEW_CHANNEL, deny: 0n },
      ],
      memberOverride: {
        allow: PermissionBits.SEND_MESSAGES,
        deny: PermissionBits.CONNECT,
      },
    });

    expect(canView(perms)).toBe(true);
    expect(canSend(perms)).toBe(true);
    expect(canManageMessages(perms)).toBe(true);
    expect(canConnectVoice(perms)).toBe(false);
  });

  it('allows within same role overwrite tier override denies across roles', () => {
    const perms = resolvePermissions({
      isOwner: false,
      roles: [
        { permissions: PermissionBits.VIEW_CHANNEL | PermissionBits.SEND_MESSAGES },
      ],
      channelOverridesByRole: [
        { allow: 0n, deny: PermissionBits.SEND_MESSAGES },
        { allow: PermissionBits.SEND_MESSAGES, deny: 0n },
      ],
    });

    expect(canSend(perms)).toBe(true);
  });

  it('serializes and parses string and numeric permission bitfields safely', () => {
    const bitmask = PermissionBits.MANAGE_CHANNELS | PermissionBits.MANAGE_ROLES | PermissionBits.VIDEO;
    const str = serializePermissions(bitmask);
    expect(parsePermissions(str)).toBe(bitmask);
    expect(parsePermissions('0')).toBe(0n);
    expect(parsePermissions(null)).toBe(0n);
    expect(() => parsePermissions('not-a-number')).toThrow();
    expect(canManageRoles(bitmask)).toBe(true);
    expect(canVideo(bitmask)).toBe(true);
    expect(canSpeak(bitmask)).toBe(false);
    expect(canAddReactions(DEFAULT_EVERYONE_PERMISSIONS)).toBe(true);
    expect(canModerate(PermissionBits.BAN_MEMBERS)).toBe(true);
    expect(hasPermission(bitmask, PermissionBits.MANAGE_CHANNELS)).toBe(true);
    expect(canManageNicknames(PermissionBits.MANAGE_NICKNAMES)).toBe(true);
    expect(canManageNicknames(bitmask)).toBe(false);
  });
});
