import { createHostConfig } from './host_config.mjs';

// Compatibility for callers of the raw policy core that used implicit host conventions.
export const LEGACY_HOST_CONFIG = createHostConfig({
  allowUnknownTool: true,
  toolMatchers: [
    { pattern: /(?:^|__)(?:pwsh|powershell|shell|exec|exec_command|bash|cmd)$/i, role: 'shell' },
    { pattern: /browser_/i, role: 'browser' },
    { pattern: /click/, role: 'browserClick' },
    { pattern: /navigate/, role: 'browserNavigate' },
    { pattern: /(?:^|__)native_|(?:^|__)memory_/i, role: 'native' },
    { pattern: /web|search|research|browser|workers?/i, outboundArgKeys: ['query', 'url', 'text', 'prompt', 'description', 'task', 'message'] },
    { pattern: /calendar/i, role: 'calendar' },
    { pattern: /(?:workers?__|worker_)/i, role: 'worker' },
    { pattern: /send_(?:email|message)|(?:email|telegram).*send|send.*(?:email|telegram)|create_post|publish_post/i, role: 'messaging' },
  ],
  localWorkerProviders: ['host-local'],
  protectedPaths: {
    sensitivePathPatterns: [
      /\.dpapi$/i,
      { pattern: /^\.ssh(?:\/|$)/, rootKeys: ['user_home'], relativeToRoot: true },
      /(?:^|\/)profiles\/.*\/(cookies|login data)$/i,
      { pattern: /(?:^|\/)microsoft\/(?:credentials|protect|vault)(?:\/|$)/i, rootKeys: ['user_home', 'local_app_data'] },
      {
        pattern: /(?:^|\/)(settings\.yaml|startup\.log|\.env)$/,
        rootKeys: ['home'], withinPattern: /(?:^|\/)\.agent-host[^/]*(?:\/|$)/i,
      },
    ],
    hostConfigPatterns: [
      /^(?:host-overrides\.yaml|settings\.yaml\.[^/]+|\.credentials\.yaml|work\/\.env|profiles\/[^/]+\/(?:host-overrides\.yaml|package\.json|compatibility\.json|pnpm-workspace\.yaml)|profiles\/[^/]+\/node_modules(?:\/.*)?|tool-presets(?:\/.*)?)$/i,
    ],
    protectedRootKeys: {
      write: ['memory_home', 'live_tree', 'host_app'], writeExceptAllowed: ['home'],
      hostConfig: 'home', backups: 'backups', liveTree: 'live_tree', system: 'system_root', ownerApi: 'owner_api',
    },
    systemPaths: {
      fallbackRoot: 'c:/windows',
      driveRoots: ['program files', 'program files (x86)'],
      drivePatterns: [/^\/users(?:\/[^/]+)?$/i],
    },
    systemDriveFallback: 'c:',
    envPrefixes: [
      { pattern: /^~(?=\/|$)/, rootKey: 'user_home' },
      { pattern: /^\$env:USERPROFILE/i, rootKey: 'user_home' },
      { pattern: /^\$env:LOCALAPPDATA/i, rootKey: 'local_app_data' },
    ],
    secretScripts: ['credential-helper.py'],
    ownerApiProtectedPaths: [/^\/api\/session(?:\/|$)/i],
    ownerApiSensitiveQueryParams: ['token'],
    browserActionPatterns: {
      click: [/send message|publish|post message|отправить сообщение|опубликовать|отправить пост/i],
      submit: [/message|сообщени|post|публикац/i],
    },
  },
});
