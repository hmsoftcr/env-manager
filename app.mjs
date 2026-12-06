// @ts-check

import { buildEnvFile, parseAlias, parseTemplate } from './env-data.mjs';
import {
  createVault,
  dataCounter,
  isAcceptablePassword,
  isVaultEnvelope,
  openVault,
  raiseCounterFloor,
  readCounterFloor,
  readEnvelope,
  readPreviousEnvelope,
  RollbackError,
  sealVault,
  stashPreviousEnvelope,
  writeEnvelope,
} from './vault.mjs';
import {
  createEnvVault,
  createInitialVaultData,
  mergeVaultTemplate,
  migrateVaultData,
  uniqueAlias,
} from './vault-data.mjs';
import {
  decideSyncAction,
  disableSync,
  fetchRemoteVault,
  hashVaultEnvelope,
  putRemoteVault,
  readSyncConfig,
  saveSyncConfig,
  saveSyncState,
  SyncConflictError,
  validateSyncSettings,
} from './sync.mjs';

const INITIAL_PASSWORD = '1234';
const MAX_TEMPLATE_BYTES = 1024 * 1024;
const AUTOSAVE_INTERVAL_MS = 5 * 60 * 1000;
const KEY_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;
const COPY = Object.freeze({
  es: Object.freeze({
    eyebrow: 'Herramienta local de configuración',
    appTitle: 'Variables de entorno',
    intro: 'Prepare archivos .env desde plantillas locales. ' +
      'Los valores y las plantillas se cifran en este navegador.',
    footer: 'La bóveda cifrada se guarda en este navegador. Solo se envía a un servicio externo si configura ' +
      'la sincronización opcional; si olvida la contraseña, no se puede recuperar.',
    firstRunTitle: 'Comience con una bóveda',
    firstRunIntro: 'Restaure una copia cifrada con su contraseña actual, que seguirá siendo la contraseña de la ' +
      'bóveda, o cree una bóveda nueva con una contraseña nueva.',
    syncRestoreTitle: 'Descargar desde otro dispositivo',
    syncRestoreIntro: 'Ingrese la URL privada de su Worker y la clave API para descargar una bóveda cifrada. ' +
      'Al completar la descarga, se guardarán aquí y se activará la sincronización.',
    syncRestoreButton: 'Descargar bóveda cifrada',
    syncRestoreNotFound: 'No se encontró una bóveda cifrada. Revise la URL del Worker e inténtelo de nuevo.',
    syncRestoreSuccess: 'Se descargó una bóveda cifrada. Desbloquéela con su contraseña.',
    restoreBackupButton: 'Restaurar copia cifrada',
    createNewVault: 'Crear una bóveda nueva',
    setupTitle: 'Configure la bóveda local',
    setupIntro: 'No hay una bóveda guardada en este navegador. El código temporal de primer uso es 1234; ' +
      'cámbielo ahora por una contraseña nueva.',
    initialPassword: 'Código temporal de primer uso',
    newPassword: 'Nueva contraseña de la bóveda',
    confirmPassword: 'Confirme la nueva contraseña',
    setupButton: 'Crear bóveda cifrada',
    setupCodeError: 'El código de primer uso no coincide.',
    passwordShort: 'Use una contraseña nueva de al menos 12 caracteres. No use 1234.',
    passwordMismatch: 'Las contraseñas nuevas no coinciden.',
    setupSecurity: 'El código 1234 solo permite iniciar esta configuración. No se guarda ni puede desbloquear ' +
      'la bóveda después de crearla.',
    unlockTitle: 'Desbloquee la bóveda',
    unlockIntro: 'Ingrese la contraseña que eligió al configurarla. No se requiere nombre de usuario.',
    password: 'Contraseña',
    unlockButton: 'Desbloquear',
    rollbackDetected: 'La copia guardada es más antigua que una versión que este equipo ya había abierto. ' +
      'Es posible que la sincronización haya devuelto una copia vieja. No se modificó nada: ' +
      'restaure una copia de seguridad o abra la bóveda en otro equipo.',
    rollbackRecovered: 'La copia sincronizada era más antigua que la de este equipo y se descartó. ' +
      'Se recuperó la versión anterior de este equipo; revise sus datos.',
    wrongPassword: 'No se pudo abrir la bóveda. Revise la contraseña o los datos locales; ' +
      'no se modificó ni se borró nada.',
    settingsTitle: 'Configuración del archivo .env',
    settingsIntro: 'Los nombres, valores predeterminados y comentarios se cargan desde la plantilla seleccionada. ' +
      'Los campos sensibles se ocultan inicialmente.',
    securityNote: 'Se guardan localmente el texto cifrado, la sal y el vector de inicialización. La clave derivada ' +
      'de su contraseña solo permanece en memoria mientras la bóveda está desbloqueada.',
    downloadWarning: 'El archivo .env descargado contiene los valores en texto claro. ' +
      'No lo comparta ni lo agregue al repositorio.',
    backupWarning: 'Esta bóveda reside en este equipo salvo que configure la sincronización opcional.',
    save: 'Guardar cambios',
    download: 'Descargar .env',
    exportBackup: 'Exportar copia cifrada',
    importBackup: 'Importar copia cifrada',
    backupExported: 'Copia cifrada descargada. Use la contraseña de esta bóveda para restaurarla.',
    backupReadError: 'No se pudo leer la copia. Seleccione un archivo de copia cifrada válido.',
    backupPasswordTitle: 'Importar copia cifrada',
    backupPasswordIntro: 'Ingrese la contraseña usada para crear esta copia.',
    backupPassword: 'Contraseña de la copia',
    backupPasswordError: 'No se pudo abrir la copia. Revise la contraseña o el archivo; no se modificó nada.',
    backupReplaceConfirm: 'Esto reemplazará todas las bóvedas guardadas en este navegador. La contraseña de la copia ' +
      'será la contraseña de la bóveda restaurada. ¿Desea continuar?',
    backupImported: 'Se restauraron todas las bóvedas desde la copia cifrada.',
    backupImportError: 'No se pudo guardar la copia restaurada. La bóveda actual no se modificó.',
    addVariable: 'Añadir variable',
    actionMenus: 'Menú de acciones',
    fileMenu: 'Archivo',
    editMenu: 'Editar',
    vaultMenu: 'Bóveda',
    indexTitle: 'Índice de variables',
    unnamedVariable: 'Sin nombre',
    vaultSelectorLabel: 'Bóveda seleccionada',
    alias: 'Alias de la bóveda',
    sourceFile: 'Plantilla: {file}',
    importTemplate: 'Cargar plantilla',
    manageTemplates: 'Administrar plantillas',
    templateListTitle: 'Plantillas guardadas',
    templateListIntro: 'Edite el texto de una plantilla o elimine una plantilla guardada.',
    editTemplate: 'Editar texto',
    removeTemplate: 'Eliminar',
    removeTemplateNamed: 'Eliminar plantilla {name}',
    templateRemoveConfirm: '¿Eliminar la plantilla "{name}"? Guarde los cambios para confirmar la eliminación.',
    templateLastCannotRemove: 'Debe conservar al menos una plantilla guardada.',
    templateRemoved: 'Plantilla eliminada. Guarde los cambios para confirmar la eliminación.',
    templateUpdated: 'Plantilla actualizada. Guarde los cambios para cifrarla en el almacenamiento local.',
    rawTemplateTitle: 'Editar plantilla',
    rawTemplateIntro: 'Edite el archivo .example directamente. Los valores existentes se conservan; ' +
      'las variables eliminadas se mueven a variables adicionales.',
    rawTemplate: 'Texto de la plantilla',
    applyTemplate: 'Aplicar cambios',
    templateImported: 'Plantilla agregada. Guarde los cambios para cifrarla en el almacenamiento local.',
    templateLoadError: 'No se pudo leer la plantilla seleccionada.',
    templateFileTypeError: 'Seleccione un archivo de plantilla con extensión .example, no un archivo .env.',
    templateTooLarge: 'La plantilla debe tener un tamaño máximo de 1 MB.',
    templateNoSettings: 'La plantilla no contiene variables KEY=VALUE válidas.',
    aliasRequired: 'Ingrese un alias para cada bóveda.',
    aliasDuplicate: 'Cada bóveda debe tener un alias diferente.',
    aliasTooLong: 'Los alias no pueden superar 100 caracteres.',
    unnamedVault: 'Sin alias',
    changePassword: 'Cambiar contraseña',
    lock: 'Bloquear',
    syncSettings: 'Sincronización',
    syncTitle: 'Sincronización cifrada opcional',
    syncIntro: 'Configure su propio Cloudflare Worker. Solo se envía la bóveda cifrada; la contraseña nunca se envía.',
    syncEndpoint: 'URL de su Worker',
    syncApiKey: 'Clave API',
    syncKeyPlaceholder: 'Deje en blanco para conservar la clave de esta URL',
    syncSecurity: 'La clave API se guarda en este navegador y autoriza a leer o reemplazar la copia cifrada. ' +
      'Use HTTPS y no comparta la clave.',
    syncSave: 'Guardar y sincronizar',
    syncDisable: 'Desactivar sincronización',
    syncCancel: 'Cancelar',
    syncConfigError: 'Introduzca una URL HTTPS válida y una clave API de al menos 32 caracteres.',
    syncSettingsInvalid: 'La configuración de sincronización guardada no es válida. Vuelva a configurarla.',
    syncDisabled: 'Sincronización desactivada. La bóveda sigue guardada localmente.',
    syncReady: 'Sincronización configurada. Este Worker todavía no tiene una bóveda.',
    syncUpToDate: 'La bóveda ya está sincronizada.',
    syncPushed: 'La bóveda cifrada se sincronizó.',
    syncPulled: 'Se descargó una bóveda cifrada. Desbloquéela con su contraseña.',
    syncConflict: 'Conflicto de sincronización. Ninguna copia se reemplazó; resuélvalo en Sincronización.',
    syncFailed: 'Falló la sincronización. Los cambios siguen guardados localmente; revise la URL, la clave y la conexión.',
    syncConflictTitle: 'Resolver conflicto de sincronización',
    syncConflictIntro: 'La copia remota cambió. Elija qué copia cifrada conservar.',
    syncUseRemote: 'Usar copia remota',
    syncKeepLocal: 'Reemplazar copia remota con este dispositivo',
    syncRemoteMissing: 'La copia remota ya no existe. Puede volver a crearla desde este dispositivo.',
    syncRemoteSelected: 'Se cargó la copia remota. Desbloquéela con su contraseña.',
    syncLocalSelected: 'Se reemplazó la copia remota con la copia de este dispositivo.',
    unsaved: 'Hay cambios sin guardar.',
    saved: 'Cambios guardados localmente.',
    saving: 'Guardando…',
    saveError: 'No se pudo guardar la bóveda local. Revise el espacio y los permisos de almacenamiento del navegador.',
    variablesTitle: 'Variables de la plantilla',
    customTitle: 'Variables adicionales',
    customIntro: 'Añada pares clave/valor que no estén en .env.example. Se agregarán al final del archivo descargado.',
    emptyCustom: 'Todavía no hay variables adicionales.',
    variableName: 'Nombre de variable',
    variableValue: 'Valor',
    remove: 'Quitar',
    showValue: 'Mostrar',
    hideValue: 'Ocultar',
    invalidName: 'Use un nombre de variable válido: letras, números y guion bajo; no puede comenzar con un número.',
    duplicateName: 'No repita nombres de variables ni use nombres que ya estén en la plantilla.',
    invalidValue: 'Los valores deben estar en una sola línea y no pueden contener caracteres de control.',
    downloadIncomplete: 'Hay {count} valores vacíos. Algunos pueden ser opcionales. ' +
      '¿Desea descargar el archivo de todos modos?',
    downloadError: 'No se pudo preparar el archivo .env. Revise los nombres y valores de las variables adicionales.',
    passwordDialogTitle: 'Cambiar contraseña de la bóveda',
    currentPassword: 'Contraseña actual',
    updatePassword: 'Actualizar contraseña',
    cancel: 'Cancelar',
    passwordChanged: 'Contraseña actualizada. Use la nueva contraseña la próxima vez que desbloquee la bóveda.',
    currentPasswordError: 'La contraseña actual no es correcta.',
    passwordUpdatedError: 'No se pudo actualizar la contraseña. La bóveda guardada no se modificó.',
    startupError: 'No se pudo cargar .env.example o leer la bóveda local. No se modificaron los datos.',
    serviceWorkerError: 'No se pudo preparar el modo PWA sin conexión. ' +
      'Puede continuar mientras este servidor local esté activo.',
    install: 'Instalar',
    installUnavailable: 'Use el menú del navegador y elija Instalar aplicación o Añadir a Dock.',
    discardChanges: 'Hay cambios sin guardar. ¿Desea descartarlos y bloquear la bóveda?',
  }),
  en: Object.freeze({
    eyebrow: 'Local configuration tool',
    appTitle: 'Environment variables',
    intro: 'Prepare .env files from local templates. ' +
      'Values and templates are encrypted in this browser.',
    footer: 'The encrypted vault is stored in this browser. It is sent to an external service only if you configure ' +
      'optional sync; if you forget the password, it cannot be recovered.',
    firstRunTitle: 'Get started with a vault',
    firstRunIntro: 'Restore an encrypted backup using its current password, which will remain the vault password, ' +
      'or create a new vault with a new password.',
    syncRestoreTitle: 'Download from another device',
    syncRestoreIntro: 'Enter your private Worker URL and API key to download an encrypted vault. ' +
      'After a successful download, they are saved in this browser and sync is enabled.',
    syncRestoreButton: 'Download encrypted vault',
    syncRestoreNotFound: 'No encrypted vault was found. Check the Worker URL and try again.',
    syncRestoreSuccess: 'Encrypted vault downloaded. Unlock it with its password.',
    restoreBackupButton: 'Restore encrypted backup',
    createNewVault: 'Create a new vault',
    setupTitle: 'Set up the local vault',
    setupIntro: 'There is no vault saved in this browser. The temporary first-use code is 1234; ' +
      'change it now to a new password.',
    initialPassword: 'Temporary first-use code',
    newPassword: 'New vault password',
    confirmPassword: 'Confirm new password',
    setupButton: 'Create encrypted vault',
    setupCodeError: 'The first-use code does not match.',
    passwordShort: 'Use a new password of at least 12 characters. Do not use 1234.',
    passwordMismatch: 'The new passwords do not match.',
    setupSecurity: 'Code 1234 only starts setup. It is not saved and cannot unlock the vault after it is created.',
    unlockTitle: 'Unlock the vault',
    unlockIntro: 'Enter the password you chose during setup. No username is required.',
    password: 'Password',
    unlockButton: 'Unlock',
    rollbackDetected: 'The saved copy is older than a version this device had already opened. ' +
      'Sync may have served an old copy. Nothing was changed: restore a backup or open the vault on ' +
      'another device.',
    rollbackRecovered: 'The synced copy was older than this device\'s copy and was discarded. ' +
      'This device\'s previous version was recovered; review your data.',
    wrongPassword: 'The vault could not be opened. Check the password or local data; ' +
      'nothing was changed or deleted.',
    settingsTitle: '.env file settings',
    settingsIntro: 'Names, default values, and comments are loaded from the selected template. ' +
      'Sensitive fields are hidden initially.',
    securityNote: 'Only the ciphertext, salt, and initialization vector are stored locally. The key derived from ' +
      'your password remains in memory only while the vault is unlocked.',
    downloadWarning: 'The downloaded .env file contains plaintext values. Do not share it or add it to the repository.',
    backupWarning: 'This vault lives on this computer unless you configure optional sync.',
    save: 'Save changes',
    download: 'Download .env',
    exportBackup: 'Export encrypted backup',
    importBackup: 'Import encrypted backup',
    backupExported: 'Encrypted backup downloaded. Use this vault’s password to restore it.',
    backupReadError: 'The backup could not be read. Choose a valid encrypted backup file.',
    backupPasswordTitle: 'Import encrypted backup',
    backupPasswordIntro: 'Enter the password used to create this backup.',
    backupPassword: 'Backup password',
    backupPasswordError: 'The backup could not be opened. Check the password or file; nothing was changed.',
    backupReplaceConfirm: 'This will replace every vault saved in this browser. The backup password will become the ' +
      'restored vault password. Continue?',
    backupImported: 'All vaults were restored from the encrypted backup.',
    backupImportError: 'The restored backup could not be saved. The current vault was not changed.',
    addVariable: 'Add variable',
    actionMenus: 'Action menus',
    fileMenu: 'File',
    editMenu: 'Edit',
    vaultMenu: 'Vault',
    indexTitle: 'Variable index',
    unnamedVariable: 'Unnamed',
    vaultSelectorLabel: 'Selected vault',
    alias: 'Vault alias',
    sourceFile: 'Template: {file}',
    importTemplate: 'Load template',
    manageTemplates: 'Manage templates',
    templateListTitle: 'Saved templates',
    templateListIntro: 'Edit a template’s raw text or remove a saved template.',
    editTemplate: 'Edit raw text',
    removeTemplate: 'Remove',
    removeTemplateNamed: 'Remove template {name}',
    templateRemoveConfirm: 'Remove the "{name}" template? Save changes to confirm the removal.',
    templateLastCannotRemove: 'At least one saved template must remain.',
    templateRemoved: 'Template removed. Save changes to confirm the removal.',
    templateUpdated: 'Template updated. Save changes to encrypt it in local storage.',
    rawTemplateTitle: 'Edit template',
    rawTemplateIntro: 'Edit the .example file directly. Existing values are preserved; ' +
      'removed variables are moved to additional variables.',
    rawTemplate: 'Template text',
    applyTemplate: 'Apply changes',
    templateImported: 'Template added. Save changes to encrypt it in local storage.',
    templateLoadError: 'The selected template could not be read.',
    templateFileTypeError: 'Choose a template file ending in .example, not a .env file.',
    templateTooLarge: 'The template must be no larger than 1 MB.',
    templateNoSettings: 'The template contains no valid KEY=VALUE variables.',
    aliasRequired: 'Enter an alias for every vault.',
    aliasDuplicate: 'Each vault must have a different alias.',
    aliasTooLong: 'Aliases cannot exceed 100 characters.',
    unnamedVault: 'Unnamed',
    changePassword: 'Change password',
    lock: 'Lock',
    syncSettings: 'Sync',
    syncTitle: 'Optional encrypted sync',
    syncIntro: 'Configure your own Cloudflare Worker. Only the encrypted vault is sent; your password is never sent.',
    syncEndpoint: 'Your Worker URL',
    syncApiKey: 'API key',
    syncKeyPlaceholder: 'Leave blank to keep the key saved for this URL',
    syncSecurity: 'The API key is stored in this browser and authorizes reading or replacing the encrypted copy. ' +
      'Use HTTPS and do not share the key.',
    syncSave: 'Save and sync',
    syncDisable: 'Disable sync',
    syncCancel: 'Cancel',
    syncConfigError: 'Enter a valid HTTPS URL and an API key of at least 32 characters.',
    syncSettingsInvalid: 'Saved sync settings are invalid. Configure sync again.',
    syncDisabled: 'Sync disabled. The vault is still saved locally.',
    syncReady: 'Sync is configured. This Worker does not have a vault yet.',
    syncUpToDate: 'The vault is already up to date.',
    syncPushed: 'Encrypted vault synced.',
    syncPulled: 'Downloaded an encrypted vault. Unlock it with its password.',
    syncConflict: 'Sync conflict. Neither copy was replaced; resolve it in Sync settings.',
    syncFailed: 'Sync failed. Changes remain saved locally; check the URL, key, and connection.',
    syncConflictTitle: 'Resolve sync conflict',
    syncConflictIntro: 'The remote copy changed. Choose which encrypted copy to keep.',
    syncUseRemote: 'Use remote copy',
    syncKeepLocal: 'Replace remote copy with this device',
    syncRemoteMissing: 'The remote copy no longer exists. You can recreate it from this device.',
    syncRemoteSelected: 'Loaded the remote copy. Unlock it with its password.',
    syncLocalSelected: 'Replaced the remote copy with this device’s copy.',
    unsaved: 'There are unsaved changes.',
    saved: 'Changes saved locally.',
    saving: 'Saving…',
    saveError: 'The local vault could not be saved. Check browser storage space and permissions.',
    variablesTitle: 'Template variables',
    customTitle: 'Additional variables',
    customIntro: 'Add key/value pairs not defined in .env.example. They will be appended to the downloaded file.',
    emptyCustom: 'There are no additional variables yet.',
    variableName: 'Variable name',
    variableValue: 'Value',
    remove: 'Remove',
    showValue: 'Show',
    hideValue: 'Hide',
    invalidName: 'Enter a valid variable name: letters, numbers, and underscores; it cannot start with a number.',
    duplicateName: 'Variable names must be unique and cannot duplicate a template variable.',
    invalidValue: 'Values must be a single line and cannot contain control characters.',
    downloadIncomplete: '{count} values are empty. Some may be optional. Download the file anyway?',
    downloadError: 'The .env file could not be prepared. Check additional variable names and values.',
    passwordDialogTitle: 'Change vault password',
    currentPassword: 'Current password',
    updatePassword: 'Update password',
    cancel: 'Cancel',
    passwordChanged: 'Password updated. Use the new password the next time you unlock the vault.',
    currentPasswordError: 'The current password is incorrect.',
    passwordUpdatedError: 'The password could not be updated. The saved vault was not changed.',
    startupError: 'Could not load .env.example or read the local vault. No data was changed.',
    serviceWorkerError: 'Offline PWA setup failed. You can continue while this local server is running.',
    install: 'Install',
    installUnavailable: 'Use the browser menu and choose Install app or Add to Dock.',
    discardChanges: 'There are unsaved changes. Discard them and lock the vault?',
  }),
});

const app = document.getElementById('app');
const notice = document.getElementById('notice');
const languageButton = document.getElementById('language-button');
const installButton = document.getElementById('install-button');
const syncSettingsButton = document.getElementById('sync-settings-button');
const vaultSelector = document.getElementById('vault-selector');
const vaultSelect = document.getElementById('vault-select');
const templateFileInput = document.getElementById('template-file');
const backupFileInput = document.getElementById('backup-file');

if (!(app instanceof HTMLElement)
  || !(notice instanceof HTMLElement)
  || !(languageButton instanceof HTMLButtonElement)
  || !(installButton instanceof HTMLButtonElement)
  || !(syncSettingsButton instanceof HTMLButtonElement)
  || !(vaultSelector instanceof HTMLElement)
  || !(vaultSelect instanceof HTMLSelectElement)
  || !(templateFileInput instanceof HTMLInputElement)
  || !(backupFileInput instanceof HTMLInputElement))
  throw new Error('The environment manager page is incomplete.');

const vaultSelectorElement = /** @type {HTMLElement} */ (vaultSelector);
const vaultSelectElement = /** @type {HTMLSelectElement} */ (vaultSelect);
const templateFileInputElement = /** @type {HTMLInputElement} */ (templateFileInput);
const backupFileInputElement = /** @type {HTMLInputElement} */ (backupFileInput);
const syncSettingsButtonElement = /** @type {HTMLButtonElement} */ (syncSettingsButton);

/**
 * @typedef {{ key: string, defaultValue: string, help: string }} TemplateSetting
 * @typedef {{ version: 1, iterations: number, salt: string, iv: string, ciphertext: string }} VaultEnvelope
 * @typedef {{
 *   version: 1,
 *   endpoint: string,
 *   apiKey: string,
 *   revision: number | null,
 *   syncedEnvelopeHash: string | null,
 * }} SyncConfig
 * @typedef {{ id: string, key: string, value: string }} CustomEntry
 * @typedef {{
 *   id: string,
 *   alias: string,
 *   sourceName: string,
 *   isDefault: boolean,
 *   template: string,
 *   settings: Record<string, string>,
 *   custom: CustomEntry[],
 * }} EnvVault
 * @typedef {{ schemaVersion: 2, vaults: EnvVault[], activeVaultId: string, counter?: number }} VaultData
 * @typedef {{ settings: Record<string, string>, custom: CustomEntry[] }} LegacyVaultData
 * @typedef {VaultData | LegacyVaultData} StoredVaultData
 */

const systemLocale = navigator.languages?.[0] ?? navigator.language;

/** @type {'es' | 'en'} */
let language = /^es(?:-|$)/i.test(systemLocale) ? 'es' : 'en';

/** @type {TemplateSetting[]} */
let templateSettings = [];

/** @type {VaultData | null} */
let vaultData = null;

/** @type {CryptoKey | null} */
let vaultKey = null;

/** @type {VaultEnvelope | null} */
let envelope = null;
let dirty = false;
/** @type {Promise<void> | null} */
let savePromise = null;
/** @type {Promise<string> | null} */
let syncPromise = null;
let syncAgain = false;
/** @type {{ remote: { revision: number, envelope: VaultEnvelope } | null } | null} */
let pendingRemoteConflict = null;
let deferredInstallPrompt = null;

/**
 * @param {string} key
 * @returns {string}
 */
function t(key) {
  const copy = COPY[language];
  return /** @type {Record<string, string>} */ (copy)[key] ?? key;
}

function updateStaticCopy() {
  document.documentElement.lang = language === 'es' ? 'es-CR' : 'en';
  document.title = `${t('appTitle')} · Env Manager`;
  for (const element of document.querySelectorAll('[data-copy]')) {
    const key = element.getAttribute('data-copy');
    if (key)
      element.textContent = t(key);
  }

  languageButton.textContent = language === 'es' ? 'English' : 'Español';
  languageButton.setAttribute(
    'aria-label',
    language === 'es' ? 'Cambiar idioma a inglés' : 'Change language to Spanish',
  );
  installButton.textContent = t('install');
  syncSettingsButtonElement.textContent = t('syncSettings');
  vaultSelectElement.setAttribute('aria-label', t('vaultSelectorLabel'));
}

/**
 * @param {string} message
 * @param {'info' | 'error'} [kind]
 */
function showNotice(message, kind = 'info') {
  notice.textContent = message;
  notice.dataset.kind = kind;
  notice.hidden = message.length === 0;
}

/**
 * @returns {EnvVault | null}
 */
function getActiveVault() {
  const data = vaultData;
  if (!data)
    return null;

  return data.vaults.find((vault) => vault.id === data.activeVaultId) ?? null;
}

function updateActiveTemplate() {
  const activeVault = getActiveVault();
  templateSettings = activeVault ? parseTemplate(activeVault.template) : [];
}

function refreshVaultSelector() {
  if (!vaultData) {
    vaultSelectorElement.hidden = true;
    return;
  }

  vaultSelectElement.replaceChildren();
  for (const vault of vaultData.vaults) {
    const option = document.createElement('option');
    option.value = vault.id;
    option.textContent = vault.alias || t('unnamedVault');
    vaultSelectElement.append(option);
  }
  vaultSelectElement.value = vaultData.activeVaultId;
  vaultSelectorElement.hidden = false;
}

function markDirty() {
  dirty = true;
  const saveButton = app.querySelector('[data-action="save"]');
  if (saveButton instanceof HTMLButtonElement)
    saveButton.disabled = false;

  const saveState = app.querySelector('[data-role="save-state"]');
  if (saveState)
    saveState.textContent = t('unsaved');
}

/**
 * @param {string} labelText
 * @param {'text' | 'password'} type
 * @returns {{ wrapper: HTMLLabelElement, input: HTMLInputElement }}
 */
function makeAccessField(labelText, type) {
  const wrapper = document.createElement('label');
  wrapper.className = 'form-field';

  const label = document.createElement('span');
  label.textContent = labelText;

  const input = document.createElement('input');
  input.type = type;
  input.autocomplete = 'off';
  input.required = true;

  wrapper.append(label, input);
  return { wrapper, input };
}

/**
 * @param {string} title
 * @param {string} intro
 * @param {{ label: string, type: 'text' | 'password' }[]} fields
 * @param {string} buttonText
 * @param {(values: string[]) => Promise<void>} submit
 */
function renderAccessPanel(title, intro, fields, buttonText, submit) {
  app.replaceChildren();

  const panel = document.createElement('section');
  panel.className = 'panel access-panel';

  const heading = document.createElement('h2');
  heading.textContent = title;

  const description = document.createElement('p');
  description.className = 'panel-intro';
  description.textContent = intro;

  const form = document.createElement('form');
  form.className = 'access-form';
  form.autocomplete = 'off';

  /** @type {HTMLInputElement[]} */
  const inputs = [];
  for (const field of fields) {
    const { wrapper, input } = makeAccessField(field.label, field.type);
    inputs.push(input);
    form.append(wrapper);
  }

  const button = document.createElement('button');
  button.className = 'button button-primary';
  button.type = 'submit';
  button.textContent = buttonText;
  form.append(button);

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    void submit(inputs.map((input) => input.value));
  });

  panel.append(heading, description, form);
  app.append(panel);
}

function renderSetup() {
  renderAccessPanel(
    t('setupTitle'),
    t('setupIntro'),
    [
      { label: t('initialPassword'), type: 'password' },
      { label: t('newPassword'), type: 'password' },
      { label: t('confirmPassword'), type: 'password' },
    ],
    t('setupButton'),
    async ([initialPassword, newPassword, confirmation]) => {
      showNotice('');
      if (initialPassword !== INITIAL_PASSWORD) {
        showNotice(t('setupCodeError'), 'error');
        return;
      }
      if (!isAcceptablePassword(newPassword)) {
        showNotice(t('passwordShort'), 'error');
        return;
      }
      if (newPassword !== confirmation) {
        showNotice(t('passwordMismatch'), 'error');
        return;
      }

      const data = createInitialVaultData(templateText);
      data.counter = 1;
      try {
        const created = await createVault(data, newPassword);
        writeEnvelope(created.envelope);
        raiseCounterFloor(1);
        envelope = created.envelope;
        vaultKey = created.key;
        vaultData = data;
        updateActiveTemplate();
        dirty = false;
        showNotice('');
        renderUnlocked();
        syncInBackground();
      } catch {
        showNotice(t('saveError'), 'error');
      }
    },
  );

  const note = document.createElement('p');
  note.className = 'security-note';
  note.textContent = t('setupSecurity');
  app.querySelector('.panel')?.append(note);
}

function renderFirstRun() {
  app.replaceChildren();

  const panel = document.createElement('section');
  panel.className = 'panel access-panel';

  const heading = document.createElement('h2');
  heading.textContent = t('firstRunTitle');

  const description = document.createElement('p');
  description.className = 'panel-intro';
  description.textContent = t('firstRunIntro');

  const syncSection = document.createElement('section');
  syncSection.className = 'first-run-sync';
  const syncHeading = document.createElement('h3');
  syncHeading.textContent = t('syncRestoreTitle');
  const syncDescription = document.createElement('p');
  syncDescription.className = 'panel-intro';
  syncDescription.textContent = t('syncRestoreIntro');
  const syncForm = document.createElement('form');
  syncForm.className = 'access-form first-run-sync-form';
  syncForm.autocomplete = 'off';

  const endpointField = makeAccessField(t('syncEndpoint'), 'text');
  endpointField.input.type = 'url';
  endpointField.input.autocomplete = 'url';
  const apiKeyField = makeAccessField(t('syncApiKey'), 'password');
  syncForm.append(endpointField.wrapper, apiKeyField.wrapper);

  const downloadSync = document.createElement('button');
  downloadSync.className = 'button button-secondary';
  downloadSync.type = 'submit';
  downloadSync.textContent = t('syncRestoreButton');
  syncForm.append(downloadSync);
  syncForm.addEventListener('submit', (event) => {
    event.preventDefault();
    showNotice('');

    /** @type {{ endpoint: string, apiKey: string }} */
    let settings;
    try {
      settings = validateSyncSettings(endpointField.input.value, apiKeyField.input.value);
    } catch {
      showNotice(t('syncConfigError'), 'error');
      return;
    }

    downloadSync.disabled = true;
    void (async () => {
      try {
        const config = {
          version: 1,
          ...settings,
          revision: null,
          syncedEnvelopeHash: null,
        };
        const remote = await fetchRemoteVault(config);
        if (!remote) {
          showNotice(t('syncRestoreNotFound'), 'error');
          return;
        }

        const hash = await hashVaultEnvelope(remote.envelope);
        const savedConfig = saveSyncConfig(settings.endpoint, settings.apiKey);
        if (!saveSyncState(savedConfig, remote.revision, hash))
          throw new Error('The sync settings changed before the downloaded vault could be saved.');

        writeEnvelope(remote.envelope);
        envelope = remote.envelope;
        renderCurrentAccess();
        showNotice(t('syncRestoreSuccess'));
      } catch {
        showNotice(t('syncFailed'), 'error');
      } finally {
        downloadSync.disabled = false;
      }
    })();
  });
  syncSection.append(syncHeading, syncDescription, syncForm);

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const restore = makeButton(t('restoreBackupButton'), 'button button-secondary', 'restore-backup');
  restore.addEventListener('click', () => backupFileInputElement.click());
  const create = makeButton(t('createNewVault'), 'button button-primary', 'create-vault');
  create.addEventListener('click', renderSetup);

  actions.append(restore, create);
  panel.append(heading, description, syncSection, actions);
  app.append(panel);
}

function renderUnlock() {
  renderAccessPanel(
    t('unlockTitle'),
    t('unlockIntro'),
    [{ label: t('password'), type: 'password' }],
    t('unlockButton'),
    async ([password]) => {
      showNotice('');
      if (!envelope) {
        showNotice(t('startupError'), 'error');
        return;
      }

      try {
        /** @type {Awaited<ReturnType<typeof openVault>>} */
        let opened;
        let recovered = false;
        try {
          opened = await openVault(envelope, password, readCounterFloor());
        } catch (error) {
          if (!(error instanceof RollbackError))
            throw error;

          // The saved copy is older than one this device already had (a rolled-back sync copy replaced it).
          // Go back to the copy that was replaced, if it is still here and current.
          const previous = readPreviousEnvelope();
          if (!previous) {
            showNotice(t('rollbackDetected'), 'error');
            return;
          }
          try {
            opened = await openVault(previous, password, readCounterFloor());
          } catch {
            showNotice(t('rollbackDetected'), 'error');
            return;
          }
          writeEnvelope(previous);
          envelope = previous;
          recovered = true;
        }
        raiseCounterFloor(dataCounter(opened.data));
        const beforeMigration = JSON.stringify(opened.data);
        vaultData = migrateVaultData(opened.data, templateText);
        vaultKey = opened.key;
        updateActiveTemplate();
        dirty = JSON.stringify(vaultData) !== beforeMigration;
        renderUnlocked();
        if (recovered)
          showNotice(t('rollbackRecovered'), 'error');
        else if (dirty)
          showNotice(t('unsaved'));
        if (recovered)
          syncInBackground();
      } catch {
        showNotice(t('wrongPassword'), 'error');
      }
    },
  );
}

/**
 * @param {string} key
 * @returns {boolean}
 */
function isSensitive(key) {
  return /(PASSWORD|TOKEN|SECRET|_KEY$)/i.test(key);
}

/**
 * @param {string} value
 * @param {string} key
 * @param {boolean} isSecret
 * @returns {HTMLDivElement}
 */
function makeValueRow(value, key, isSecret) {
  const row = document.createElement('div');
  row.className = 'value-row';

  const input = document.createElement('input');
  input.className = 'env-input';
  input.type = isSecret ? 'password' : 'text';
  input.value = value;
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.dataset.fieldType = key.startsWith('custom:')
    ? 'custom-value'
    : 'setting';
  if (key.startsWith('custom:')) {
    input.dataset.customId = key.slice('custom:'.length);
  } else {
    input.dataset.settingKey = key;
  }
  row.append(input);

  if (isSecret) {
    const reveal = document.createElement('button');
    reveal.className = 'reveal-button';
    reveal.type = 'button';
    reveal.textContent = t('showValue');
    reveal.setAttribute('aria-label', t('showValue'));
    reveal.setAttribute('aria-pressed', 'false');
    reveal.addEventListener('click', () => {
      const isHidden = input.type === 'password';
      input.type = isHidden ? 'text' : 'password';
      reveal.textContent = t(isHidden ? 'hideValue' : 'showValue');
      reveal.setAttribute('aria-label', t(isHidden ? 'hideValue' : 'showValue'));
      reveal.setAttribute('aria-pressed', String(isHidden));
    });
    row.append(reveal);
  }

  return row;
}

/**
 * @param {TemplateSetting} setting
 * @returns {HTMLDivElement}
 */
function makeTemplateField(setting) {
  const card = document.createElement('article');
  card.className = 'field-card';

  const header = document.createElement('div');
  header.className = 'field-header';

  const key = document.createElement('label');
  key.className = 'field-key';
  key.htmlFor = `setting-${setting.key}`;
  key.textContent = setting.key;
  header.append(key);
  card.append(header);

  if (setting.help) {
    const help = document.createElement('p');
    help.className = 'field-help';
    help.textContent = setting.help;
    card.append(help);
  }

  const row = makeValueRow(
    getActiveVault()?.settings[setting.key] ?? setting.defaultValue,
    setting.key,
    isSensitive(setting.key),
  );
  const input = row.querySelector('input');
  if (input)
    input.id = `setting-${setting.key}`;
  card.append(row);

  return card;
}

/**
 * @param {{ id: string, key: string, value: string }} entry
 * @returns {HTMLDivElement}
 */
function makeCustomField(entry) {
  const row = document.createElement('div');
  row.className = 'custom-entry';

  const keyInput = document.createElement('input');
  keyInput.className = 'custom-key';
  keyInput.type = 'text';
  keyInput.value = entry.key;
  keyInput.autocomplete = 'off';
  keyInput.spellcheck = false;
  keyInput.setAttribute('aria-label', t('variableName'));
  keyInput.dataset.fieldType = 'custom-key';
  keyInput.dataset.customId = entry.id;

  const value = makeValueRow(
    entry.value,
    `custom:${entry.id}`,
    true,
  );
  const valueInput = value.querySelector('input');
  if (valueInput) {
    valueInput.id = `custom-value-${entry.id}`;
    valueInput.setAttribute('aria-label', t('variableValue'));
  }

  const remove = document.createElement('button');
  remove.className = 'remove-custom button-danger';
  remove.type = 'button';
  remove.textContent = t('remove');
  remove.setAttribute('aria-label', `${t('remove')} ${entry.key}`);
  remove.addEventListener('click', () => {
    const activeVault = getActiveVault();
    if (!activeVault)
      return;

    activeVault.custom = activeVault.custom.filter((item) => item.id !== entry.id);
    markDirty();
    renderUnlocked();
  });

  row.append(keyInput, value, remove);
  return row;
}

function renderUnlocked() {
  const activeVault = getActiveVault();
  if (!vaultData || !activeVault)
    return;

  refreshVaultSelector();
  app.replaceChildren();

  const workspace = document.createElement('div');
  workspace.className = 'workspace-layout';
  const variableIndex = makeVariableIndex(activeVault);
  const workspaceShell = document.createElement('div');
  workspaceShell.className = 'workspace-shell';

  const menuBar = document.createElement('nav');
  menuBar.className = 'menu-bar';
  menuBar.setAttribute('aria-label', t('actionMenus'));

  const save = makeButton(t('save'), 'menu-item', 'save');
  save.setAttribute('aria-keyshortcuts', 'Control+S Meta+S');
  addMenuShortcut(save, 'Ctrl/Cmd+S');
  save.disabled = !dirty;
  const download = makeButton(t('download'), 'menu-item', 'download');
  download.setAttribute('aria-keyshortcuts', 'Control+E Meta+E');
  addMenuShortcut(download, 'Ctrl/Cmd+E');
  const exportBackup = makeButton(t('exportBackup'), 'menu-item', 'export-backup');
  exportBackup.setAttribute('aria-keyshortcuts', 'Control+Shift+S Meta+Shift+S');
  addMenuShortcut(exportBackup, 'Ctrl/Cmd+Shift+S');
  const importBackup = makeButton(t('importBackup'), 'menu-item', 'import-backup');
  const add = makeButton(t('addVariable'), 'menu-item', 'add');
  const importTemplate = makeButton(t('importTemplate'), 'menu-item', 'import-template');
  importTemplate.setAttribute('aria-keyshortcuts', 'Control+O Meta+O');
  addMenuShortcut(importTemplate, 'Ctrl/Cmd+O');
  const manageTemplates = makeButton(t('manageTemplates'), 'menu-item', 'manage-templates');
  const changePassword = makeButton(t('changePassword'), 'menu-item', 'change-password');
  const lock = makeButton(t('lock'), 'menu-item', 'lock');
  menuBar.append(
    makeActionMenu(t('fileMenu'), [save, download, importTemplate]),
    makeActionMenu(t('editMenu'), [add, manageTemplates]),
    makeActionMenu(t('vaultMenu'), [exportBackup, importBackup, changePassword, lock]),
  );

  const panel = document.createElement('section');
  panel.className = 'panel settings-panel';

  const heading = document.createElement('h2');
  heading.textContent = t('settingsTitle');

  const intro = document.createElement('p');
  intro.className = 'panel-intro';
  intro.textContent = t('settingsIntro');

  const aliasField = document.createElement('label');
  aliasField.className = 'form-field vault-alias-field';
  const aliasLabel = document.createElement('span');
  aliasLabel.textContent = t('alias');
  const aliasInput = document.createElement('input');
  aliasInput.type = 'text';
  aliasInput.value = activeVault.alias;
  aliasInput.maxLength = 100;
  aliasInput.autocomplete = 'off';
  aliasInput.dataset.fieldType = 'vault-alias';
  aliasField.append(aliasLabel, aliasInput);

  const source = document.createElement('p');
  source.className = 'field-help template-source';
  source.textContent = t('sourceFile').replace('{file}', activeVault.sourceName);

  const security = document.createElement('p');
  security.className = 'security-note';
  security.textContent = t('securityNote');

  const downloadWarning = document.createElement('p');
  downloadWarning.className = 'security-note';
  downloadWarning.textContent = t('downloadWarning');

  const backupWarning = document.createElement('p');
  backupWarning.className = 'security-note';
  backupWarning.textContent = t('backupWarning');

  const saveState = document.createElement('p');
  saveState.className = 'save-state';
  saveState.dataset.role = 'save-state';
  saveState.textContent = dirty ? t('unsaved') : t('saved');

  const templateTitle = document.createElement('h3');
  templateTitle.className = 'subsection';
  templateTitle.textContent = t('variablesTitle');

  const fields = document.createElement('div');
  fields.className = 'field-list';
  for (const setting of templateSettings)
    fields.append(makeTemplateField(setting));

  const customTitle = document.createElement('h3');
  customTitle.className = 'subsection';
  customTitle.textContent = t('customTitle');

  const customIntro = document.createElement('p');
  customIntro.className = 'panel-intro';
  customIntro.textContent = t('customIntro');

  const customFields = document.createElement('div');
  customFields.className = 'custom-fields';
  if (activeVault.custom.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'field-help';
    empty.textContent = t('emptyCustom');
    customFields.append(empty);
  } else {
    for (const entry of activeVault.custom)
      customFields.append(makeCustomField(entry));
  }

  panel.append(
    heading,
    intro,
    aliasField,
    source,
    security,
    downloadWarning,
    backupWarning,
    saveState,
    templateTitle,
    fields,
    customTitle,
    customIntro,
    customFields,
  );
  workspace.append(variableIndex, panel);
  workspaceShell.append(menuBar, workspace);
  app.append(workspaceShell);
  menuBar.addEventListener('click', (event) => {
    if (!(event.target instanceof HTMLButtonElement))
      return;

    for (const menu of menuBar.querySelectorAll('details[open]'))
      menu.open = false;
  });
  add.addEventListener('click', addCustomField);
  importTemplate.addEventListener('click', () => templateFileInputElement.click());
  manageTemplates.addEventListener('click', openTemplateManager);
  save.addEventListener('click', () => void saveChanges());
  download.addEventListener('click', () => void downloadEnvFile());
  exportBackup.addEventListener('click', () => void exportEncryptedBackup());
  importBackup.addEventListener('click', () => backupFileInputElement.click());
  changePassword.addEventListener('click', openPasswordDialog);
  lock.addEventListener('click', lockVault);
}

function openTemplateManager() {
  const data = vaultData;
  if (!data)
    return;

  const dialog = document.createElement('dialog');
  dialog.className = 'template-manager-dialog';
  const panel = document.createElement('section');
  panel.className = 'dialog-panel';

  const heading = document.createElement('h2');
  heading.id = 'template-manager-title';
  heading.textContent = t('templateListTitle');
  dialog.setAttribute('aria-labelledby', heading.id);

  const intro = document.createElement('p');
  intro.className = 'panel-intro';
  intro.textContent = t('templateListIntro');

  const list = document.createElement('ul');
  list.className = 'template-management-list';
  for (const vault of data.vaults) {
    const item = document.createElement('li');
    item.className = 'template-management-item';

    const details = document.createElement('div');
    details.className = 'template-management-details';
    const name = document.createElement('strong');
    name.textContent = vault.alias || t('unnamedVault');
    const source = document.createElement('span');
    source.textContent = vault.sourceName;
    details.append(name, source);

    const actions = document.createElement('div');
    actions.className = 'template-management-actions';
    const edit = makeButton(t('editTemplate'), 'button button-secondary', 'edit-template');
    edit.addEventListener('click', () => openTemplateEditor(vault.id, dialog));
    const remove = makeButton(t('removeTemplate'), 'button button-danger', 'remove-template');
    remove.setAttribute(
      'aria-label',
      t('removeTemplateNamed').replace('{name}', vault.alias || t('unnamedVault')),
    );
    remove.disabled = data.vaults.length <= 1;
    remove.title = remove.disabled ? t('templateLastCannotRemove') : '';
    remove.addEventListener('click', () => {
      if (data.vaults.length <= 1) {
        showNotice(t('templateLastCannotRemove'), 'error');
        return;
      }

      const confirmation = t('templateRemoveConfirm')
        .replace('{name}', vault.alias || t('unnamedVault'));
      if (!window.confirm(confirmation))
        return;

      dialog.close();
      removeTemplate(vault.id);
    });
    actions.append(edit, remove);
    item.append(details, actions);
    list.append(item);
  }

  const keepTemplateNote = document.createElement('p');
  keepTemplateNote.className = 'field-help';
  keepTemplateNote.textContent = t('templateLastCannotRemove');
  keepTemplateNote.hidden = data.vaults.length > 1;

  const close = makeButton(t('cancel'), 'button button-secondary', 'close-template-manager');
  close.addEventListener('click', () => dialog.close());
  const footer = document.createElement('div');
  footer.className = 'dialog-actions';
  footer.append(close);

  panel.append(heading, intro, list, keepTemplateNote, footer);
  dialog.append(panel);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog)
      dialog.close();
  });
  app.append(dialog);
  dialog.showModal();
}

/**
 * @param {string} vaultId
 * @param {HTMLDialogElement} managerDialog
 */
function openTemplateEditor(vaultId, managerDialog) {
  const data = vaultData;
  const vault = data?.vaults.find((item) => item.id === vaultId);
  if (!data || !vault)
    return;

  const dialog = document.createElement('dialog');
  dialog.className = 'template-editor-dialog';
  const panel = document.createElement('section');
  panel.className = 'dialog-panel';

  const heading = document.createElement('h2');
  heading.id = 'template-editor-title';
  heading.textContent = t('rawTemplateTitle');
  dialog.setAttribute('aria-labelledby', heading.id);

  const intro = document.createElement('p');
  intro.className = 'panel-intro';
  intro.textContent = t('rawTemplateIntro');

  const editor = document.createElement('div');
  editor.className = 'template-editor';
  const highlight = document.createElement('pre');
  highlight.className = 'template-highlight';
  highlight.setAttribute('aria-hidden', 'true');
  const code = document.createElement('code');
  highlight.append(code);

  const textarea = document.createElement('textarea');
  textarea.className = 'template-editor-input';
  textarea.setAttribute('aria-label', t('rawTemplate'));
  textarea.autocapitalize = 'off';
  textarea.autocomplete = 'off';
  textarea.spellcheck = false;
  textarea.wrap = 'off';
  textarea.value = vault.template;

  const updateHighlight = () => {
    code.innerHTML = highlightTemplate(textarea.value);
  };
  updateHighlight();
  textarea.addEventListener('input', updateHighlight);
  textarea.addEventListener('scroll', () => {
    highlight.scrollTop = textarea.scrollTop;
    highlight.scrollLeft = textarea.scrollLeft;
  });
  textarea.addEventListener('keydown', (event) => {
    if (event.key !== 'Tab')
      return;
    event.preventDefault();
    textarea.setRangeText('\t', textarea.selectionStart, textarea.selectionEnd, 'end');
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
  });
  editor.append(highlight, textarea);

  const error = document.createElement('p');
  error.className = 'field-help template-editor-error';
  error.setAttribute('role', 'alert');
  error.hidden = true;
  textarea.addEventListener('input', () => {
    error.hidden = true;
  });

  const cancel = makeButton(t('cancel'), 'button button-secondary', 'cancel-template-edit');
  cancel.addEventListener('click', () => dialog.close());
  const apply = makeButton(t('applyTemplate'), 'button button-primary', 'apply-template');
  apply.addEventListener('click', () => {
    const template = textarea.value;
    if (new TextEncoder().encode(template).byteLength > MAX_TEMPLATE_BYTES) {
      error.textContent = t('templateTooLarge');
      error.hidden = false;
      return;
    }
    if (parseTemplate(template).length === 0) {
      error.textContent = t('templateNoSettings');
      error.hidden = false;
      return;
    }

    const index = data.vaults.findIndex((item) => item.id === vaultId);
    if (index < 0)
      throw new Error('The edited template is no longer saved.');

    data.vaults[index] = mergeVaultTemplate(data.vaults[index], template);
    if (data.activeVaultId === vaultId)
      updateActiveTemplate();
    markDirty();
    dialog.close();
    managerDialog.close();
    renderUnlocked();
    showNotice(t('templateUpdated'));
  });
  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  actions.append(cancel, apply);

  panel.append(heading, intro, editor, error, actions);
  dialog.append(panel);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog)
      dialog.close();
  });
  managerDialog.append(dialog);
  dialog.showModal();
  textarea.focus();
}

/**
 * @param {string} vaultId
 */
function removeTemplate(vaultId) {
  const data = vaultData;
  if (!data || data.vaults.length <= 1)
    return;

  const index = data.vaults.findIndex((vault) => vault.id === vaultId);
  if (index < 0)
    return;

  data.vaults.splice(index, 1);
  if (data.activeVaultId === vaultId)
    data.activeVaultId = data.vaults[Math.min(index, data.vaults.length - 1)].id;
  updateActiveTemplate();
  markDirty();
  renderUnlocked();
  showNotice(t('templateRemoved'));
}

/**
 * @param {string} text
 * @returns {string}
 */
function highlightTemplate(text) {
  return text.split('\n').map((line) => {
    if (/^\s*#/.test(line))
      return `<span class="syntax-comment">${escapeHtml(line)}</span>`;

    const match = /^([A-Za-z_][A-Za-z0-9_]*)(=)(.*)$/.exec(line);
    if (!match)
      return escapeHtml(line);

    const [, key, equals, value] = match;
    const valueClass = /^(['"]).*\1$/.test(value) ? 'syntax-quoted' : 'syntax-value';
    return `<span class="syntax-key">${escapeHtml(key)}</span>`
      + `<span class="syntax-equals">${equals}</span>`
      + `<span class="${valueClass}">${escapeHtml(value)}</span>`;
  }).join('\n');
}

/**
 * @param {string} text
 * @returns {string}
 */
function escapeHtml(text) {
  return text.replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character] ?? character);
}

/**
 * @param {string} text
 * @param {string} className
 * @param {string} action
 * @returns {HTMLButtonElement}
 */
function makeButton(text, className, action) {
  const button = document.createElement('button');
  button.className = className;
  button.type = 'button';
  button.textContent = text;
  button.dataset.action = action;
  return button;
}

/**
 * @param {EnvVault} activeVault
 * @returns {HTMLElement}
 */
function makeVariableIndex(activeVault) {
  const aside = document.createElement('aside');
  aside.className = 'variable-index';

  const heading = document.createElement('h2');
  heading.textContent = t('indexTitle');

  const navigation = document.createElement('nav');
  navigation.setAttribute('aria-label', t('indexTitle'));

  const templateList = document.createElement('ul');
  templateList.className = 'index-list';
  for (const setting of templateSettings) {
    const item = document.createElement('li');
    const button = makeIndexButton(
      setting.key,
      `setting-${setting.key}`,
      activeVault.settings[setting.key] ?? setting.defaultValue,
      isSensitive(setting.key),
    );
    button.dataset.indexSettingKey = setting.key;
    item.append(button);
    templateList.append(item);
  }

  navigation.append(templateList);
  if (activeVault.custom.length > 0) {
    const customHeading = document.createElement('h3');
    customHeading.className = 'index-section-title';
    customHeading.textContent = t('customTitle');

    const customList = document.createElement('ul');
    customList.className = 'index-list';
    for (const entry of activeVault.custom) {
      const button = makeIndexButton(
        entry.key || t('unnamedVariable'),
        `custom-value-${entry.id}`,
        entry.value,
        true,
      );
      button.dataset.indexCustomId = entry.id;
      const item = document.createElement('li');
      item.append(button);
      customList.append(item);
    }

    navigation.append(customHeading, customList);
  }

  aside.append(heading, navigation);
  return aside;
}

/**
 * @param {string} label
 * @param {string} targetId
 * @param {string} value
 * @param {boolean} isMasked
 * @returns {HTMLButtonElement}
 */
function makeIndexButton(label, targetId, value, isMasked = false) {
  const button = makeButton('', 'index-item', 'index');
  const indexLabel = document.createElement('span');
  indexLabel.className = 'index-label';
  indexLabel.textContent = label;

  const indexValue = document.createElement('span');
  indexValue.className = 'index-value';
  indexValue.textContent = formatIndexValue(value, isMasked);

  button.append(indexLabel, indexValue);
  button.dataset.indexMasked = String(isMasked);
  button.title = formatIndexValue(value, isMasked);
  button.addEventListener('click', () => {
    for (const item of document.querySelectorAll('.index-item[aria-current="location"]'))
      item.removeAttribute('aria-current');

    button.setAttribute('aria-current', 'location');
    const target = document.getElementById(targetId);
    if (!(target instanceof HTMLElement))
      return;

    target.scrollIntoView({
      behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
      block: 'center',
    });
    if (target instanceof HTMLInputElement)
      target.focus({ preventScroll: true });
  });

  return button;
}

/**
 * @param {string} value
 * @param {boolean} isMasked
 * @returns {string}
 */
function formatIndexValue(value, isMasked) {
  if (!isMasked || !value)
    return value;
  if (value.length <= 8)
    return '••••';

  return `${value.slice(0, 4)}...${value.slice(-4)}`;
}

/**
 * @param {Element | null} indexItem
 * @param {string} value
 */
function updateIndexValue(indexItem, value) {
  const isMasked = indexItem instanceof HTMLButtonElement &&
    indexItem.dataset.indexMasked === 'true';
  const displayValue = formatIndexValue(value, isMasked);
  const indexValue = indexItem?.querySelector('.index-value');
  if (indexValue)
    indexValue.textContent = displayValue;
  if (indexItem instanceof HTMLButtonElement)
    indexItem.title = displayValue;
}

/**
 * @param {HTMLButtonElement} button
 * @param {string} shortcut
 */
function addMenuShortcut(button, shortcut) {
  const label = document.createElement('span');
  label.className = 'menu-item-label';
  label.textContent = button.textContent;

  const hint = document.createElement('span');
  hint.className = 'menu-item-shortcut';
  hint.textContent = shortcut;

  button.replaceChildren(label, hint);
  button.title = shortcut;
}

/**
 * @param {HTMLButtonElement} button
 * @param {string} text
 */
function setMenuItemLabel(button, text) {
  const label = button.querySelector('.menu-item-label');
  if (label)
    label.textContent = text;
  else
    button.textContent = text;
}

/**
 * @param {string} title
 * @param {HTMLButtonElement[]} buttons
 * @returns {HTMLDetailsElement}
 */
function makeActionMenu(title, buttons) {
  const details = document.createElement('details');
  details.className = 'action-menu';

  const summary = document.createElement('summary');
  summary.textContent = title;

  const popup = document.createElement('div');
  popup.className = 'action-menu-popup';
  for (const button of buttons)
    popup.append(button);

  details.append(summary, popup);
  details.addEventListener('toggle', () => {
    if (!details.open)
      return;

    for (const menu of document.querySelectorAll('details.action-menu[open]')) {
      if (menu !== details)
        menu.open = false;
    }
  });

  return details;
}

document.addEventListener('click', (event) => {
  const target = event.target;
  if (!(target instanceof Node))
    return;

  for (const menu of document.querySelectorAll('details.action-menu[open]')) {
    if (!menu.contains(target))
      menu.open = false;
  }
});

document.addEventListener('keydown', (event) => {
  const hasShortcutModifier = event.ctrlKey || event.metaKey;
  if (hasShortcutModifier && !event.altKey && vaultData) {
    const key = event.key.toLowerCase();
    let action = null;
    if (key === 's' && event.shiftKey)
      action = 'export-backup';
    else if (key === 's')
      action = 'save';
    else if (key === 'o' && !event.shiftKey)
      action = 'import-template';
    else if (key === 'e' && !event.shiftKey)
      action = 'download';

    if (action) {
      event.preventDefault();
      if (action === 'save')
        void saveChanges();
      else if (action === 'export-backup')
        void exportEncryptedBackup();
      else if (action === 'import-template')
        templateFileInputElement.click();
      else
        void downloadEnvFile();
      return;
    }
  }

  if (event.key !== 'Escape')
    return;

  const menu = document.querySelector('details.action-menu[open]');
  if (!(menu instanceof HTMLDetailsElement))
    return;

  menu.open = false;
  menu.querySelector('summary')?.focus();
});

function addCustomField() {
  const activeVault = getActiveVault();
  if (!activeVault)
    return;

  const usedKeys = new Set([
    ...templateSettings.map((setting) => setting.key),
    ...activeVault.custom.map((entry) => entry.key),
  ]);
  let number = 1;
  while (usedKeys.has(`CUSTOM_KEY_${number}`))
    number += 1;

  const entry = {
    id: crypto.randomUUID(),
    key: `CUSTOM_KEY_${number}`,
    value: '',
  };
  activeVault.custom.push(entry);
  markDirty();
  renderUnlocked();
  app.querySelector(`[data-custom-id="${entry.id}"].custom-key`)?.focus();
}

app.addEventListener('input', (event) => {
  const input = event.target;
  const activeVault = getActiveVault();
  if (!(input instanceof HTMLInputElement) || !activeVault)
    return;

  const { fieldType, settingKey, customId } = input.dataset;
  let changed = false;
  if (fieldType === 'setting' && settingKey) {
    activeVault.settings[settingKey] = input.value;
    const indexItem = app.querySelector(`[data-index-setting-key="${settingKey}"]`);
    updateIndexValue(indexItem, input.value);
    changed = true;
  } else if (fieldType === 'custom-value' && customId) {
    const entry = activeVault.custom.find((item) => item.id === customId);
    if (entry) {
      entry.value = input.value;
      const indexItem = app.querySelector(`[data-index-custom-id="${customId}"]`);
      updateIndexValue(indexItem, input.value);
      changed = true;
    }
  } else if (fieldType === 'custom-key' && customId) {
    const entry = activeVault.custom.find((item) => item.id === customId);
    if (entry) {
      entry.key = input.value;
      const indexItem = app.querySelector(`[data-index-custom-id="${customId}"]`);
      const indexLabel = indexItem?.querySelector('.index-label');
      if (indexLabel)
        indexLabel.textContent = input.value || t('unnamedVariable');
      changed = true;
    }
  } else if (fieldType === 'vault-alias') {
    activeVault.alias = input.value;
    refreshVaultSelector();
    changed = true;
  }

  if (changed)
    markDirty();
});

vaultSelectElement.addEventListener('change', () => {
  const data = vaultData;
  if (!data || !data.vaults.some((vault) => vault.id === vaultSelectElement.value))
    return;

  data.activeVaultId = vaultSelectElement.value;
  updateActiveTemplate();
  markDirty();
  renderUnlocked();
  showNotice('');
});

templateFileInputElement.addEventListener('change', () => {
  const file = templateFileInputElement.files?.item(0);
  const data = vaultData;
  templateFileInputElement.value = '';
  if (!file || !data)
    return;
  if (!file.name.toLowerCase().endsWith('.example')) {
    showNotice(t('templateFileTypeError'), 'error');
    return;
  }
  if (file.size > MAX_TEMPLATE_BYTES) {
    showNotice(t('templateTooLarge'), 'error');
    return;
  }

  void (async () => {
    try {
      const text = await file.text();
      if (vaultData !== data)
        return;
      if (parseTemplate(text).length === 0) {
        showNotice(t('templateNoSettings'), 'error');
        return;
      }

      const fileAlias = file.name
        .replace(/\.env\.example$/i, '')
        .replace(/\.example$/i, '')
        .replace(/\.env$/i, '')
        .trim() || 'New vault';
      const alias = uniqueAlias(parseAlias(text) ?? fileAlias, data.vaults);
      const vault = createEnvVault(text, alias, file.name);
      data.vaults.push(vault);
      data.activeVaultId = vault.id;
      updateActiveTemplate();
      dirty = true;
      renderUnlocked();
      showNotice(t('templateImported'));
    } catch {
      showNotice(t('templateLoadError'), 'error');
    }
  })();
});

backupFileInputElement.addEventListener('change', () => {
  const file = backupFileInputElement.files?.item(0);
  backupFileInputElement.value = '';
  if (!file)
    return;

  void (async () => {
    try {
      const backup = JSON.parse(await file.text());
      if (!isVaultEnvelope(backup)) {
        showNotice(t('backupReadError'), 'error');
        return;
      }

      openBackupDialog(backup);
    } catch {
      showNotice(t('backupReadError'), 'error');
    }
  })();
});

languageButton.addEventListener('click', () => {
  language = language === 'es' ? 'en' : 'es';
  updateStaticCopy();
  if (vaultData) {
    renderUnlocked();
  } else {
    renderCurrentAccess();
  }
});

syncSettingsButtonElement.addEventListener('click', openSyncDialog);

/**
 * @param {VaultData} data
 * @returns {string | null}
 */
function validateData(data) {
  const aliases = new Set();
  for (const vault of data.vaults) {
    const alias = vault.alias.trim();
    if (!alias)
      return t('aliasRequired');
    if (alias.length > 100)
      return t('aliasTooLong');

    const normalizedAlias = alias.toLowerCase();
    if (aliases.has(normalizedAlias))
      return t('aliasDuplicate');
    aliases.add(normalizedAlias);

    const keys = new Set(parseTemplate(vault.template).map((setting) => setting.key));
    for (const entry of vault.custom) {
      if (!KEY_PATTERN.test(entry.key))
        return t('invalidName');
      if (keys.has(entry.key))
        return t('duplicateName');
      keys.add(entry.key);
      if (CONTROL_CHARACTERS.test(entry.value))
        return t('invalidValue');
    }

    for (const value of Object.values(vault.settings)) {
      if (CONTROL_CHARACTERS.test(value))
        return t('invalidValue');
    }
  }

  return null;
}

async function saveChanges() {
  if (!vaultData || !vaultKey || !envelope)
    return;
  if (savePromise) {
    await savePromise;
    if (dirty)
      await saveChanges();
    return;
  }

  const validationError = validateData(vaultData);
  if (validationError) {
    showNotice(validationError, 'error');
    return;
  }

  for (const vault of vaultData.vaults)
    vault.alias = vault.alias.trim();

  const saveButton = app.querySelector('[data-action="save"]');
  if (saveButton instanceof HTMLButtonElement) {
    saveButton.disabled = true;
    setMenuItemLabel(saveButton, t('saving'));
  }
  showNotice('');

  let savedLocally = false;
  savePromise = (async () => {
    try {
      vaultData.counter = dataCounter(vaultData) + 1;
      const snapshot = JSON.stringify(vaultData);
      const updatedEnvelope = await sealVault(JSON.parse(snapshot), vaultKey, envelope);
      writeEnvelope(updatedEnvelope);
      raiseCounterFloor(dataCounter(JSON.parse(snapshot)));
      envelope = updatedEnvelope;
      dirty = JSON.stringify(vaultData) !== snapshot;
      renderUnlocked();
      savedLocally = true;
    } catch {
      if (saveButton instanceof HTMLButtonElement) {
        saveButton.disabled = false;
        setMenuItemLabel(saveButton, t('save'));
      }
      showNotice(t('saveError'), 'error');
    }
  })();
  try {
    await savePromise;
  } finally {
    savePromise = null;
  }

  if (savedLocally && !dirty)
    syncInBackground();
}

/**
 * @returns {Promise<string>}
 */
function synchronizeVault() {
  if (syncPromise) {
    syncAgain = true;
    return syncPromise;
  }

  syncPromise = (async () => {
    let result = 'disabled';
    do {
      syncAgain = false;
      result = await synchronizeVaultOnce();
    } while (syncAgain);
    return result;
  })().finally(() => {
    syncPromise = null;
  });
  return syncPromise;
}

/**
 * @returns {Promise<string>}
 */
async function synchronizeVaultOnce() {
  const config = readSyncConfig();
  if (!config)
    return 'disabled';
  if (dirty)
    return 'deferred';

  const localEnvelope = envelope;
  const remote = await fetchRemoteVault(config);
  if (dirty || envelope !== localEnvelope)
    return 'deferred';

  const remoteHash = remote ? await hashVaultEnvelope(remote.envelope) : null;
  const localHash = localEnvelope ? await hashVaultEnvelope(localEnvelope) : null;
  const action = decideSyncAction(config, localHash, remote?.revision ?? null, remoteHash);
  if (action === 'empty')
    return 'empty';
  if (action === 'conflict') {
    pendingRemoteConflict = { remote };
    return 'conflict';
  }
  if (action === 'pull' && remote && remoteHash)
    return adoptRemoteEnvelope(config, remote, remoteHash, localEnvelope);
  if (action === 'synced' && remote && remoteHash) {
    if (!saveSyncState(config, remote.revision, remoteHash))
      return 'deferred';
    pendingRemoteConflict = null;
    return 'synced';
  }
  if (action === 'push' && localEnvelope)
    return pushLocalEnvelope(config, localEnvelope, remote?.revision ?? null);
  throw new Error('The sync action could not be completed.');
}

/**
 * @param {SyncConfig} config
 * @param {VaultEnvelope} localEnvelope
 * @param {number | null} expectedRevision
 * @returns {Promise<string>}
 */
async function pushLocalEnvelope(config, localEnvelope, expectedRevision) {
  const activeConfig = readSyncConfig();
  if (!activeConfig
    || activeConfig.endpoint !== config.endpoint
    || activeConfig.apiKey !== config.apiKey)
    return 'deferred';

  try {
    const revision = await putRemoteVault(config, localEnvelope, expectedRevision);
    const hash = await hashVaultEnvelope(localEnvelope);
    if (!saveSyncState(config, revision, hash))
      return 'deferred';
    pendingRemoteConflict = null;
    return 'pushed';
  } catch (error) {
    if (!(error instanceof SyncConflictError))
      throw error;

    pendingRemoteConflict = { remote: await fetchRemoteVault(config) };
    return 'conflict';
  }
}

/**
 * @param {SyncConfig} config
 * @param {{ revision: number, envelope: VaultEnvelope }} remote
 * @param {string} hash
 * @param {VaultEnvelope | null} expectedLocalEnvelope
 * @returns {string}
 */
function adoptRemoteEnvelope(config, remote, hash, expectedLocalEnvelope) {
  const activeConfig = readSyncConfig();
  if (dirty
    || envelope !== expectedLocalEnvelope
    || !activeConfig
    || activeConfig.endpoint !== config.endpoint
    || activeConfig.apiKey !== config.apiKey)
    return 'deferred';

  stashPreviousEnvelope(envelope);
  writeEnvelope(remote.envelope);
  envelope = remote.envelope;
  if (!saveSyncState(config, remote.revision, hash))
    return 'deferred';
  pendingRemoteConflict = null;
  return 'pulled';
}

function syncInBackground() {
  void synchronizeVault()
    .then(showSyncResult)
    .catch(() => showNotice(t('syncFailed'), 'error'));
}

/**
 * @param {string} result
 */
function showSyncResult(result) {
  if (result === 'pushed') {
    showNotice(t('syncPushed'));
  } else if (result === 'pulled') {
    vaultData = null;
    vaultKey = null;
    dirty = false;
    renderCurrentAccess();
    showNotice(t('syncPulled'));
  } else if (result === 'conflict') {
    showNotice(t('syncConflict'), 'error');
  } else if (result === 'empty') {
    showNotice(t('syncReady'));
  }
}

function openSyncDialog() {
  /** @type {SyncConfig | null} */
  let currentConfig = null;
  let settingsInvalid = false;
  try {
    currentConfig = readSyncConfig();
  } catch {
    settingsInvalid = true;
  }

  const dialog = document.createElement('dialog');
  dialog.className = 'sync-dialog';
  dialog.setAttribute('aria-labelledby', 'sync-dialog-title');
  const panel = document.createElement('div');
  panel.className = 'dialog-panel';

  const heading = document.createElement('h2');
  heading.id = 'sync-dialog-title';
  heading.textContent = t('syncTitle');

  const intro = document.createElement('p');
  intro.className = 'panel-intro';
  intro.textContent = t('syncIntro');

  const form = document.createElement('form');
  form.className = 'access-form';
  form.autocomplete = 'off';

  const endpointField = document.createElement('label');
  endpointField.className = 'form-field';
  const endpointLabel = document.createElement('span');
  endpointLabel.textContent = t('syncEndpoint');
  const endpointInput = document.createElement('input');
  endpointInput.type = 'url';
  endpointInput.required = true;
  endpointInput.autocomplete = 'url';
  endpointInput.placeholder = 'https://your-worker.example.workers.dev';
  endpointInput.value = currentConfig?.endpoint ?? '';
  endpointField.append(endpointLabel, endpointInput);

  const keyField = document.createElement('label');
  keyField.className = 'form-field';
  const keyLabel = document.createElement('span');
  keyLabel.textContent = t('syncApiKey');
  const keyInput = document.createElement('input');
  keyInput.type = 'password';
  keyInput.autocomplete = 'new-password';
  keyInput.minLength = 32;
  keyInput.placeholder = currentConfig ? t('syncKeyPlaceholder') : '';
  keyField.append(keyLabel, keyInput);

  const security = document.createElement('p');
  security.className = 'security-note';
  security.textContent = t('syncSecurity');

  const error = document.createElement('p');
  error.className = 'template-editor-error';
  error.hidden = true;
  error.setAttribute('role', 'alert');

  const status = document.createElement('p');
  status.className = 'field-help';
  status.setAttribute('role', 'status');

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const save = makeButton(t('syncSave'), 'button button-primary', 'sync-save');
  save.type = 'submit';
  const disable = makeButton(t('syncDisable'), 'button button-secondary', 'sync-disable');
  disable.type = 'button';
  disable.disabled = !currentConfig && !settingsInvalid;
  const cancel = makeButton(t('syncCancel'), 'button button-secondary', 'sync-cancel');
  cancel.type = 'button';
  actions.append(save, disable, cancel);

  form.append(endpointField, keyField, security, error, status, actions);

  const conflictSection = document.createElement('section');
  conflictSection.className = 'sync-conflict';
  conflictSection.hidden = true;
  const conflictHeading = document.createElement('h3');
  conflictHeading.textContent = t('syncConflictTitle');
  const conflictIntro = document.createElement('p');
  conflictIntro.className = 'panel-intro';
  conflictIntro.textContent = t('syncConflictIntro');
  const conflictActions = document.createElement('div');
  conflictActions.className = 'dialog-actions';
  const useRemote = makeButton(t('syncUseRemote'), 'button button-secondary', 'sync-use-remote');
  useRemote.type = 'button';
  const keepLocal = makeButton(t('syncKeepLocal'), 'button button-primary', 'sync-keep-local');
  keepLocal.type = 'button';
  conflictActions.append(useRemote, keepLocal);
  conflictSection.append(conflictHeading, conflictIntro, conflictActions);
  panel.append(heading, intro, form, conflictSection);
  app.append(dialog);
  dialog.append(panel);
  dialog.addEventListener('close', () => dialog.remove(), { once: true });

  if (settingsInvalid) {
    error.textContent = t('syncSettingsInvalid');
    error.hidden = false;
  }
  if (pendingRemoteConflict)
    showPendingSyncConflict();

  function showPendingSyncConflict() {
    const conflict = pendingRemoteConflict;
    if (!conflict)
      return;
    conflictSection.hidden = false;
    conflictIntro.textContent = conflict.remote ? t('syncConflictIntro') : t('syncRemoteMissing');
    useRemote.hidden = !conflict.remote;
  }

  cancel.addEventListener('click', () => dialog.close());
  disable.addEventListener('click', () => {
    disableSync();
    pendingRemoteConflict = null;
    dialog.close();
    showNotice(t('syncDisabled'));
  });
  useRemote.addEventListener('click', () => {
    void resolveSyncConflict('remote', dialog, error);
  });
  keepLocal.addEventListener('click', () => {
    void resolveSyncConflict('local', dialog, error);
  });
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    error.hidden = true;
    save.disabled = true;
    void (async () => {
      /** @type {SyncConfig | null} */
      let existing = null;
      try {
        existing = readSyncConfig();
      } catch {
        existing = null;
      }

      try {
        let apiKey = keyInput.value;
        if (!apiKey && existing) {
          try {
            const enteredEndpoint = validateSyncSettings(endpointInput.value, existing.apiKey);
            if (enteredEndpoint.endpoint === existing.endpoint)
              apiKey = existing.apiKey;
          } catch {
            apiKey = '';
          }
        }
        const settings = validateSyncSettings(endpointInput.value, apiKey);
        saveSyncConfig(settings.endpoint, settings.apiKey);
        pendingRemoteConflict = null;
        keyInput.value = '';
        disable.disabled = false;
      } catch {
        error.textContent = t('syncConfigError');
        error.hidden = false;
        save.disabled = false;
        return;
      }

      try {
        const result = await synchronizeVault();
        status.textContent = syncResultMessage(result);
        if (result === 'conflict')
          showPendingSyncConflict();
        if (result === 'pulled')
          dialog.close();
        showSyncResult(result);
      } catch {
        error.textContent = t('syncFailed');
        error.hidden = false;
      } finally {
        save.disabled = false;
      }
    })();
  });

  dialog.showModal();
  endpointInput.focus();
}

/**
 * @param {string} result
 * @returns {string}
 */
function syncResultMessage(result) {
  if (result === 'pushed')
    return t('syncPushed');
  if (result === 'pulled')
    return t('syncPulled');
  if (result === 'conflict')
    return t('syncConflict');
  if (result === 'empty')
    return t('syncReady');
  if (result === 'synced')
    return t('syncUpToDate');
  return '';
}

/**
 * @param {'remote' | 'local'} choice
 * @param {HTMLDialogElement} dialog
 * @param {HTMLParagraphElement} error
 */
async function resolveSyncConflict(choice, dialog, error) {
  const conflict = pendingRemoteConflict;
  if (!conflict)
    return;

  error.hidden = true;
  try {
    const config = readSyncConfig();
    if (!config)
      throw new Error('Sync is disabled.');

    if (choice === 'remote') {
      if (!conflict.remote)
        return;
      if (dirty && !window.confirm(t('discardChanges')))
        return;

      const hash = await hashVaultEnvelope(conflict.remote.envelope);
      const activeConfig = readSyncConfig();
      if (!activeConfig
        || activeConfig.endpoint !== config.endpoint
        || activeConfig.apiKey !== config.apiKey)
        throw new Error('Sync settings changed.');
      stashPreviousEnvelope(envelope);
      writeEnvelope(conflict.remote.envelope);
      envelope = conflict.remote.envelope;
      if (!saveSyncState(config, conflict.remote.revision, hash))
        throw new Error('Sync settings changed.');
      pendingRemoteConflict = null;
      vaultData = null;
      vaultKey = null;
      dirty = false;
      dialog.close();
      renderCurrentAccess();
      showNotice(t('syncRemoteSelected'));
      return;
    }

    if (!envelope)
      throw new Error('There is no local vault to sync.');
    if (dirty) {
      error.textContent = t('unsaved');
      error.hidden = false;
      return;
    }
    const expectedRevision = conflict.remote?.revision ?? null;
    const revision = await putRemoteVault(config, envelope, expectedRevision);
    const hash = await hashVaultEnvelope(envelope);
    if (!saveSyncState(config, revision, hash))
      throw new Error('Sync settings changed.');
    pendingRemoteConflict = null;
    dialog.close();
    showNotice(t('syncLocalSelected'));
  } catch (caught) {
    if (caught instanceof SyncConflictError) {
      try {
        const config = readSyncConfig();
        pendingRemoteConflict = config
          ? { remote: await fetchRemoteVault(config) }
          : null;
      } catch {
        pendingRemoteConflict = null;
        error.textContent = t('syncFailed');
        error.hidden = false;
        return;
      }
      error.textContent = t('syncConflict');
    } else {
      error.textContent = t('syncFailed');
    }
    error.hidden = false;
  }
}

async function downloadEnvFile() {
  const activeVault = getActiveVault();
  if (!vaultData || !activeVault)
    return;

  const validationError = validateData(vaultData);
  if (validationError) {
    showNotice(validationError, 'error');
    return;
  }

  try {
    if (dirty) {
      await saveChanges();
      if (dirty)
        return;
    }

    const emptyCount = Object.values(activeVault.settings).filter((value) => value === '').length
      + activeVault.custom.filter((entry) => entry.value === '').length;
    if (emptyCount > 0 && !window.confirm(t('downloadIncomplete').replace('{count}', String(emptyCount))))
      return;

    const output = buildEnvFile(
      activeVault.template,
      activeVault.settings,
      activeVault.custom,
    );
    const blob = new Blob([output], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = '.env';
    anchor.hidden = true;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    showNotice('');
  } catch {
    showNotice(t('downloadError'), 'error');
  }
}

function openPasswordDialog() {
  if (!vaultData || !envelope)
    return;

  const dialog = document.createElement('dialog');
  dialog.setAttribute('aria-labelledby', 'change-password-title');
  const panel = document.createElement('div');
  panel.className = 'dialog-panel';
  const title = document.createElement('h2');
  title.id = 'change-password-title';
  title.textContent = t('passwordDialogTitle');
  const error = document.createElement('p');
  error.className = 'notice';
  error.setAttribute('role', 'alert');
  error.setAttribute('aria-live', 'assertive');
  error.hidden = true;
  const form = document.createElement('form');
  form.className = 'access-form';
  form.autocomplete = 'off';

  const current = makeAccessField(t('currentPassword'), 'password');
  const next = makeAccessField(t('newPassword'), 'password');
  const confirmation = makeAccessField(t('confirmPassword'), 'password');
  form.append(current.wrapper, next.wrapper, confirmation.wrapper);

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = makeButton(t('cancel'), 'button', 'cancel-password');
  const update = makeButton(t('updatePassword'), 'button button-primary', 'update-password');
  update.type = 'submit';
  actions.append(cancel, update);
  form.append(actions);

  cancel.addEventListener('click', () => dialog.close());
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    update.disabled = true;
    void updatePassword(
      current.input.value,
      next.input.value,
      confirmation.input.value,
      dialog,
      error,
    ).finally(() => {
      if (dialog.open)
        update.disabled = false;
    });
  });
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog)
      dialog.close();
  });
  panel.append(title, error, form);
  dialog.append(panel);
  app.append(dialog);
  dialog.showModal();
  current.input.focus();
  showNotice('');
}

async function exportEncryptedBackup() {
  if (dirty) {
    await saveChanges();
    if (dirty)
      return;
  }
  if (!envelope)
    return;

  const blob = new Blob([JSON.stringify(envelope, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  anchor.download = `env-manager-backup-${timestamp}.json`;
  anchor.hidden = true;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  showNotice(t('backupExported'));
}

/**
 * @param {VaultEnvelope} backupEnvelope
 */
function openBackupDialog(backupEnvelope) {
  const dialog = document.createElement('dialog');
  dialog.setAttribute('aria-labelledby', 'backup-password-title');
  const panel = document.createElement('div');
  panel.className = 'dialog-panel';
  const title = document.createElement('h2');
  title.id = 'backup-password-title';
  title.textContent = t('backupPasswordTitle');
  const intro = document.createElement('p');
  intro.className = 'panel-intro';
  intro.textContent = t('backupPasswordIntro');
  const error = document.createElement('p');
  error.className = 'notice';
  error.setAttribute('role', 'alert');
  error.setAttribute('aria-live', 'assertive');
  error.hidden = true;
  const form = document.createElement('form');
  form.className = 'access-form';
  form.autocomplete = 'off';
  const password = makeAccessField(t('backupPassword'), 'password');
  form.append(password.wrapper);

  const actions = document.createElement('div');
  actions.className = 'dialog-actions';
  const cancel = makeButton(t('cancel'), 'button', 'cancel-backup-import');
  const importButton = makeButton(t('importBackup'), 'button button-primary', 'confirm-backup-import');
  importButton.type = 'submit';
  actions.append(cancel, importButton);
  form.append(actions);

  cancel.addEventListener('click', () => dialog.close());
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    importButton.disabled = true;
    void restoreEncryptedBackup(
      backupEnvelope,
      password.input.value,
      dialog,
      error,
    ).finally(() => {
      if (dialog.open)
        importButton.disabled = false;
    });
  });
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog)
      dialog.close();
  });
  dialog.addEventListener('close', () => dialog.remove(), { once: true });
  panel.append(title, intro, error, form);
  dialog.append(panel);
  app.append(dialog);
  dialog.showModal();
  password.input.focus();
  showNotice('');
}

/**
 * @param {VaultEnvelope} backupEnvelope
 * @param {string} password
 * @param {HTMLDialogElement} dialog
 * @param {HTMLParagraphElement} error
 */
async function restoreEncryptedBackup(backupEnvelope, password, dialog, error) {
  /** @type {Awaited<ReturnType<typeof openVault>> | null} */
  let opened = null;
  try {
    opened = await openVault(backupEnvelope, password);
  } catch {
    error.textContent = t('backupPasswordError');
    error.hidden = false;
    return;
  }

  if (!opened)
    return;

  const restoredData = migrateVaultData(opened.data, templateText);
  // A restored copy must count as newer than anything this device has seen, so other devices accept it.
  restoredData.counter = Math.max(dataCounter(restoredData), readCounterFloor()) + 1;
  const validationError = validateData(restoredData);
  if (validationError) {
    error.textContent = validationError;
    error.hidden = false;
    return;
  }
  dialog.close();
  if (envelope && !window.confirm(t('backupReplaceConfirm')))
    return;

  /** @type {VaultEnvelope} */
  let restoredEnvelope;
  try {
    restoredEnvelope = await sealVault(restoredData, opened.key, backupEnvelope);
    writeEnvelope(restoredEnvelope);
    raiseCounterFloor(dataCounter(restoredData));
  } catch {
    showNotice(t('backupImportError'), 'error');
    return;
  }

  vaultData = restoredData;
  vaultKey = opened.key;
  envelope = restoredEnvelope;
  dirty = false;
  renderUnlocked();
  showNotice(t('backupImported'));
  syncInBackground();
}

/**
 * @param {string} currentPassword
 * @param {string} nextPassword
 * @param {string} confirmation
 * @param {HTMLDialogElement} dialog
 * @param {HTMLParagraphElement} error
 */
async function updatePassword(currentPassword, nextPassword, confirmation, dialog, error) {
  if (!vaultData || !envelope)
    return;
  if (!isAcceptablePassword(nextPassword)) {
    error.textContent = t('passwordShort');
    error.hidden = false;
    return;
  }
  if (nextPassword !== confirmation) {
    error.textContent = t('passwordMismatch');
    error.hidden = false;
    return;
  }

  try {
    await openVault(envelope, currentPassword);
  } catch {
    error.textContent = t('currentPasswordError');
    error.hidden = false;
    return;
  }

  try {
    showNotice('');
    vaultData.counter = dataCounter(vaultData) + 1;
    const created = await createVault(vaultData, nextPassword);
    writeEnvelope(created.envelope);
    raiseCounterFloor(dataCounter(vaultData));
    envelope = created.envelope;
    vaultKey = created.key;
    dirty = false;
    dialog.close();
    dialog.remove();
    renderUnlocked();
    showNotice(t('passwordChanged'));
    syncInBackground();
  } catch {
    error.textContent = t('passwordUpdatedError');
    error.hidden = false;
  }
}

function lockVault() {
  if (dirty && !window.confirm(t('discardChanges')))
    return;

  vaultData = null;
  vaultKey = null;
  dirty = false;
  showNotice('');
  renderCurrentAccess();
}

function renderCurrentAccess() {
  refreshVaultSelector();
  if (envelope) {
    renderUnlock();
  } else {
    renderFirstRun();
  }
}

window.addEventListener('beforeunload', (event) => {
  if (!dirty)
    return;

  event.preventDefault();
  event.returnValue = '';
});

/** @type {string} */
let templateText = '';

async function registerServiceWorker() {
  if (!('serviceWorker' in navigator))
    throw new Error('Service workers are unavailable.');

  await navigator.serviceWorker.register('./sw.js');
}

async function start() {
  updateStaticCopy();
  try {
    const response = await fetch('./env.example', { cache: 'no-store' });
    if (!response.ok)
      throw new Error(`Could not load the environment template (${response.status}).`);

    templateText = await response.text();
    templateSettings = parseTemplate(templateText);
    if (templateSettings.length === 0)
      throw new Error('The environment template has no settings.');

    envelope = readEnvelope();
  } catch {
    showNotice(t('startupError'), 'error');
    return;
  }

  let startupSyncResult = null;
  let shouldSyncInBackground = false;
  let syncFailed = false;
  try {
    if (readSyncConfig()) {
      if (envelope) {
        shouldSyncInBackground = true;
      } else {
        startupSyncResult = await synchronizeVault();
      }
    }
  } catch {
    syncFailed = true;
  }
  renderCurrentAccess();
  if (syncFailed) {
    showNotice(t('syncFailed'), 'error');
  } else if (startupSyncResult) {
    showSyncResult(startupSyncResult);
  }
  if (shouldSyncInBackground)
    syncInBackground();

  try {
    await registerServiceWorker();
  } catch {
    showNotice(t('serviceWorkerError'), 'error');
  }
}

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible')
    syncInBackground();
});

installButton.addEventListener('click', async () => {
  if (!deferredInstallPrompt) {
    showNotice(t('installUnavailable'));
    return;
  }

  deferredInstallPrompt.prompt();
  await deferredInstallPrompt.userChoice;
  deferredInstallPrompt = null;
  installButton.hidden = true;
});

window.addEventListener('beforeinstallprompt', (event) => {
  event.preventDefault();
  deferredInstallPrompt = event;
  installButton.hidden = false;
});

window.addEventListener('appinstalled', () => {
  installButton.hidden = true;
  deferredInstallPrompt = null;
});

window.setInterval(() => {
  if (dirty && vaultData)
    void saveChanges();
}, AUTOSAVE_INTERVAL_MS);

void start();
