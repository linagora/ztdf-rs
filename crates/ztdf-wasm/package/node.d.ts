/** Does nothing: in Node.js the module is loaded when the package is imported. */
export default function init(): Promise<void>;

export { encrypt, decrypt } from './ztdf.js';
export type {
  DecryptOptions,
  EncryptOptions,
  KasPublicKey,
  ZtdfError,
  ZtdfErrorCode,
  ZtdfIntegrityKind,
} from './ztdf.js';
