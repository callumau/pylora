/**
 * English string catalog and the tiny interpolation/fallback engine behind
 * `useI18n()`. Kept free of imports so the catalog can be verified directly
 * under Node's built-in test runner (`tests/i18n.test.mjs`).
 */

export const en = {
  'common.cancel': 'Cancel',
  'common.save': 'Save',
  'common.close': 'Close',
  'common.delete': 'Delete',
  'common.apply': 'Apply',
  'common.refresh': 'Refresh',
  'common.add': 'Add',
  'common.remove': 'Remove',
  'common.loading': 'Loading…',

  'nav.vaults': 'Vaults & Folders',
  'nav.searchPlaceholder': 'Search connections…',
  'nav.searchLabel': 'Search connections',
  'nav.local': 'Local',
  'nav.serialPorts': 'Serial Ports',
  'nav.networkUtilities': 'Network Utilities',
  'nav.containers': 'Containers & WSL',
  'nav.discovered': 'Discovered (SSH)',
  'nav.identities': 'Identities',
  'nav.tags': 'Tags',
  'nav.noTags': 'No tags in this vault.',

  'local.serial.description': 'Connect to USB and hardware serial devices on this machine.',
  'serial.title': 'Serial Ports',
  'serial.subtitle': 'Local serial devices — configure, connect and optionally save them to your vault.',
  'serial.refresh': 'Refresh',
  'serial.showAll': 'Show all ports',
  'serial.active': 'Active',
  'serial.inactive': 'Inactive',
  'serial.usb': 'USB',
  'serial.detected': 'Detected: {params}',
  'serial.defaults': 'Defaults: {params}',
  'serial.configureLaunch': 'Configure & Launch',
  'serial.hideConfig': 'Hide',
  'serial.device': 'Device',
  'serial.label': 'Device',
  'serial.baudRate': 'Baud rate',
  'serial.customBaud': 'Custom rate',
  'serial.dataBits': 'Data bits',
  'serial.parity': 'Parity',
  'serial.stopBits': 'Stop bits',
  'serial.flowControl': 'Flow control',
  'serial.parityNone': 'None',
  'serial.parityOdd': 'Odd',
  'serial.parityEven': 'Even',
  'serial.flowNone': 'None',
  'serial.flowHardware': 'Hardware',
  'serial.flowSoftware': 'Software',
  'serial.recordSession': 'Record session',
  'serial.recordSessionHint': 'Save the raw output and a readable transcript locally.',
  'serial.connect': 'Connect',
  'serial.connecting': 'Connecting…',
  'serial.saveToVault': 'Save to Vault',
  'serial.saving': 'Saving…',
  'serial.vaultName': 'Connection name',
  'serial.vaultFolder': 'Folder',
  'serial.rootFolder': 'Vault root',
  'serial.noPorts': 'No serial ports found',
  'serial.noPortsHint': 'Connect a USB serial adapter or turn on “Show all ports”.',
  'serial.noActivePorts': 'No active serial ports',
  'serial.noActivePortsHint': 'Show all ports to include inactive interfaces such as /dev/ttyS0.',
  'serial.loadError': 'Could not list serial ports: {message}',
  'serial.saved': 'Saved serial connection ‘{name}’',
  'serial.selectPort': 'Select a port to configure and launch.',
  'serial.nameRequired': 'Connection name cannot be empty',
  'serial.invalidBaud': 'Baud rate must be a positive number',

  'table.selectAll': 'Select all visible connections',
  'table.selectRow': 'Select {name}',
  'bulk.selected': '{count} selected',
  'bulk.clearSelection': 'Clear selection',
  'bulk.move': 'Move to folder',
  'bulk.tags': 'Add/remove tags',
  'bulk.delete': 'Delete selected',
  'bulk.moveTitle': 'Move selected connections',
  'bulk.moveFolder': 'Destination folder',
  'bulk.moveApply': 'Move',
  'bulk.tagsTitle': 'Update tags on selected connections',
  'bulk.addTags': 'Add tags',
  'bulk.removeTags': 'Remove tags',
  'bulk.tagsPlaceholder': 'prod, bastion',
  'bulk.tagsApply': 'Update tags',
  'bulk.deleteTitle': 'Delete {count} selected connections?',
  'bulk.deleteDescription':
    'Each connection file is removed from this vault and the deletion is committed to Git. Local overrides for them are dropped as well.',
  'bulk.deleteConfirm': 'Delete {count} connections',

  'vaultSecurity.sectionLabel': 'Vault Security',
  'vaultSecurity.sectionDescription': 'Encryption, team access and signatures',
  'vaultSecurity.title': 'Vault Security',
  'vaultSecurity.description': 'Unlock options, team recipients and manifest signature for this vault.',
  'vaultSecurity.signatureTitle': 'Manifest signature',
  'vaultSecurity.signatureDescription':
    'Verifies the manifest signature cryptographically: the signer is pinned locally on first use (TOFU), and once pinned any signer key mismatch fails closed as invalid.',
  'vaultSecurity.unsigned': 'Unsigned',
  'vaultSecurity.verified': 'Verified',
  'vaultSecurity.unpinned': 'Unpinned',
  'vaultSecurity.invalid': 'Invalid',
  'vaultSecurity.verify': 'Verify signature',
  'vaultSecurity.verifying': 'Verifying…',
  'vaultSecurity.signer': 'Signer',
  'vaultSecurity.fingerprint': 'Fingerprint',
  'vaultSecurity.noDetail': 'No signature details are available yet.',
  'vaultSecurity.teamAccessTitle': 'Team access (recipients)',
  'vaultSecurity.teamAccessDescription':
    'People who can unlock this vault with their own key. Their public key fingerprint is stored with the vault.',
  'vaultSecurity.noRecipients': 'No team recipients yet.',
  'vaultSecurity.addRecipient': 'Add recipient',
  'vaultSecurity.recipientId': 'Recipient ID',
  'vaultSecurity.recipientIdPlaceholder': 'teammate@example.com',
  'vaultSecurity.publicKey': 'Public key',
  'vaultSecurity.publicKeyPlaceholder': 'Paste the public key JSON',
  'vaultSecurity.addRecipientAction': 'Add recipient',
  'vaultSecurity.refreshRecipients': 'Refresh list',
  'vaultSecurity.removeRecipient': 'Remove recipient',
  'vaultSecurity.removeTitle': 'Remove recipient ‘{id}’?',
  'vaultSecurity.removeDescription':
    'They will no longer be able to unlock this vault with their key. Other recipients are unaffected.',
  'vaultSecurity.removeConfirm': 'Remove recipient',
  'vaultSecurity.rotateKey': 'Rotate vault key after removal',
  'vaultSecurity.rotateKeyHint': 'Requires the vault password to re-protect the vault key.',
  'vaultSecurity.passphrase': 'Vault password',
  'vaultSecurity.passphraseRequired': 'Enter the vault password to rotate the vault key',
  'vaultSecurity.recipientFieldsRequired': 'Recipient ID and public key are both required',
  'vaultSecurity.loadingRecipients': 'Loading recipients…',

  'unlock.passwordTab': 'Vault password',
  'unlock.keyFileTab': 'Unlock with key file',
  'unlock.keyFileLabel': 'Key file JSON',
  'unlock.keyFileHint':
    'Paste your recipient key JSON or choose a key file from this machine. It is used once and cleared from the form.',
  'unlock.keyFilePlaceholder': 'Paste the secret key JSON…',
  'unlock.chooseKeyFile': 'Choose key file…',
  'unlock.keyFileLoaded': 'Loaded {name}',
  'unlock.unlockWithKey': 'Unlock with key',
  'unlock.unlockingWithKey': 'Unlocking…',
  'unlock.keyFileRequired': 'Paste or choose a key file to unlock',
  'unlock.passwordDescription':
    'Your password unlocks the vault for this session. Stored in your OS Keychain for automatic unlock; never written to Git.',
  'unlock.passwordDescriptionNoRemember':
    'Your password unlocks the vault for this session only; it is never written to disk or Git.',
  'unlock.keyFileDescription':
    'Use the private key issued to you by the vault owner to unlock this vault.',
  'unlock.rememberKeychain': 'Remember in system keychain',
  'unlock.rememberKeychainHint':
    'Lets Pylora unlock this vault on the next open without a prompt.',
  'unlock.rememberKeychainReplaceHint':
    'A passphrase is already saved for this vault; this replaces it.',
  'unlock.unlockVault': 'Unlock vault',
  'unlock.unlocking': 'Unlocking…',
  'unlock.unlockWithKeychain': 'Unlock with system keychain',
  'unlock.passwordRequired': 'Enter the vault password to unlock',

  'settings.language': 'Language',
  'settings.languageHint': 'Interface language for Pylora.',
  'settings.encryptionAtRest': 'Encryption at rest',
  'settings.encryptionOn': 'Encrypted vault',
  'settings.encryptionOff': 'Plaintext vault',
  'settings.encryptionOnHint':
    'Every vault file is encrypted individually and stays protected on the Git remote.',
  'settings.encryptionOffHint':
    'Hostnames, ports and topology are readable on the Git remote until encryption is enabled.',

  'modal.vault.description':
    'A vault is a Git repository with one canonical file per connection, folder or identity (encrypted individually when encryption is enabled).',
  'modal.vault.encryptTitle': 'Vault encryption',
  'modal.vault.encryptHint':
    'Every vault file is encrypted on its own; your password unlocks the vault.',
  'modal.unlock.title': 'Unlock {name}',
  'modal.clone.description':
    'Uses Git over SSH or HTTPS so your existing keys, hardware keys and proxies work natively.',

  'connection.protocolSerial': 'Serial',
  'connection.serialDevice': 'Serial device',
  'connection.serialDevicePlaceholder': '/dev/ttyUSB0',
  'connection.serialHint': 'Local device path on this machine.',
  'connection.rdpClient': 'RDP client',
  'connection.rdpClientAuto': 'Auto',
  'connection.rdpClientFreeRdp': 'FreeRDP',
  'connection.rdpClientMstsc': 'Windows Remote Desktop (mstsc)',
  'connection.rdpClientRemmina': 'Remmina',
  'connection.advanced': 'Advanced',
  'connection.advancedHint': 'Keep-alive overrides, switch anti-idle, SSH agent forwarding, proxy command and startup script.',
  'connection.proxyCommand': 'Proxy command',
  'connection.proxyCommandHint':
    'Shared vaults ask for your approval before running a custom command on this machine.',
  'connection.proxyCommandPlaceholder': 'ssh -W %h:%p jump.example.com',
  'connection.initScript': 'Init script',
  'connection.initScriptHint':
    'Optional script run after connecting. Shared vaults require local approval first.',
  'connection.initScriptPlaceholder': 'Optional startup commands…',

  'inspector.sshSecurity': 'SSH security',
  'inspector.sshNotChecked': 'Not checked',
  'inspector.checkSsh': 'Check',
  'inspector.sshStrong': 'Strong',
  'inspector.sshReview': 'Review recommended',
  'inspector.runtimeOverrides': 'Launch overrides (one-off)',
  'inspector.runtimeOverridesHint':
    'Values entered here are used only for this launch and never saved.',
  'inspector.launchOverrides': 'Launch with overrides',
  'inspector.approveCommand': 'Approve custom command',
  'inspector.approveCommandTitle': 'Approve custom command for this connection?',
  'inspector.approveCommandDescription':
    'This vault stores a custom proxy command or init script. Approve it once on this machine so Pylora may run it when launching this connection.',
  'inspector.approve': 'Approve',
} as const

export type I18nKey = keyof typeof en
export type I18nParams = Record<string, string | number | null | undefined>

export const SUPPORTED_LOCALES = [{ code: 'en', label: 'English' }] as const

export type LocaleCode = (typeof SUPPORTED_LOCALES)[number]['code']

const catalogs: Record<string, Partial<Record<string, string>>> = { en }

/** Replace `{name}` placeholders; unknown placeholders stay visible. */
export function interpolate(template: string, params?: I18nParams): string {
  if (!params) return template
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = params[name]
    return value === undefined || value === null ? match : String(value)
  })
}

/**
 * Look up a key in `locale`, falling back to English and finally to the key
 * itself so a missing string is obvious instead of rendering blank.
 */
export function translate(locale: string, key: string, params?: I18nParams): string {
  const table = catalogs[locale]
  const template =
    (table ? table[key] : undefined) ?? en[key as I18nKey] ?? key
  return interpolate(template, params)
}

/** Standalone English translator (default) with optional locale override. */
export function t(key: string, params?: I18nParams, locale = 'en'): string {
  return translate(locale, key, params)
}
