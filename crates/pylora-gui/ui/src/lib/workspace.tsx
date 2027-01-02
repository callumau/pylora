import { createContext, useContext } from 'react'
import type {
  AppSnapshot,
  BulkSshProbeScope,
  ConnectionDto,
  ExternalUpdateStatusDto,
  InstallInfoDto,
  PackageManagerUpgradeDto,
  ToneId,
  UpdateCheckDto,
} from './types'

export type SettingsSectionId =
  | 'appearance'
  | 'terminal'
  | 'logging'
  | 'security'
  | 'updates'
  | 'providers'
  | 'ai-terminal'
  | 'mcp'

export type InspectorTabId = 'details' | 'git' | 'logs'

export type VaultModalKind =
  | 'create-vault'
  | 'clone-vault'
  | 'unlock'
  | 'encrypt'
  | 'vault-settings'
  | 'vault-git'
  | 'vault-logs'

export interface ConfirmOptions {
  title: string
  description: string
  confirmLabel: string
  tone?: 'danger' | 'default'
  action: () => void | Promise<void>
}

export interface RunOutcome {
  snapshot: AppSnapshot | null
  /** Exact backend or validation message, `null` when the action succeeded. */
  error: string | null
}

export interface WorkspaceValue {
  snapshot: AppSnapshot
  busy: boolean
  run: (promise: Promise<AppSnapshot>) => Promise<AppSnapshot | null>
  /**
   * Like `run`, but hands the failure back so a dialog can render it inline
   * instead of relying on the status toast alone.
   */
  runCaptured: (promise: Promise<AppSnapshot>) => Promise<RunOutcome>
  launchConnection: (
    id: string,
    forceNew?: boolean,
    runtimeOverrides?: Record<string, string>,
  ) => Promise<AppSnapshot | null>
  launchDiscovered: (index: number) => Promise<AppSnapshot | null>
  notify: (message: string, tone?: ToneId) => void
  openPalette: () => void
  openQuickConnect: () => void
  openConnectionEditor: (connection?: ConnectionDto | null, folderId?: string | null) => void
  openIdentities: () => void
  openSettings: (section?: SettingsSectionId) => void
  mainPane: 'connections' | 'terminal' | 'serial-ports' | 'utilities' | 'containers'
  openLocalTerminal: () => void
  openAiSshTerminal: (connectionId: string) => void
  openSerialPorts: () => void
  openUtilities: (target?: string) => void
  openContainers: () => void
  showConnectionCatalog: () => void
  openVaultModal: (kind: VaultModalKind) => void
  openBulkSshProbe: (scope: BulkSshProbeScope) => void
  openTour: () => void
  confirm: (options: ConfirmOptions) => void
  inspectorTab: InspectorTabId
  openInspectorTab: (tab: InspectorTabId) => void
  updateState: UpdateCheckDto | null
  checkingUpdates: boolean
  checkForUpdates: (opts?: { silent?: boolean }) => Promise<UpdateCheckDto | null>
  openUpdateModal: () => void
  installInfo: InstallInfoDto | null
  externalUpdate: ExternalUpdateStatusDto | null
  externalUpdateDismissed: boolean
  upgradingPackageManager: boolean
  packageManagerUpgradeResult: PackageManagerUpgradeDto | null
  runPackageManagerUpgrade: () => Promise<PackageManagerUpgradeDto | null>
  restartApp: () => Promise<void>
}

export const WorkspaceContext = createContext<WorkspaceValue | null>(null)

export function useWorkspace(): WorkspaceValue {
  const value = useContext(WorkspaceContext)
  if (!value) {
    throw new Error('useWorkspace must be used inside a WorkspaceContext.Provider')
  }
  return value
}
