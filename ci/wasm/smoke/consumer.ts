// What a TypeScript project sees of the installed package, which tsc checks
// (test-package.sh): the options, the failures and their codes.
import init, {
  decrypt,
  encrypt,
  type DecryptOptions,
  type EncryptOptions,
  type ZtdfError,
  type ZtdfErrorCode,
} from '@linagora/ztdf';

const controller = new AbortController();

const toDecrypt: DecryptOptions = {
  kasEndpoint: 'https://relay.example.test/api',
  token: async (kasUrl: string) => `a token for ${kasUrl}`,
  signal: controller.signal,
};

const toEncrypt: EncryptOptions = {
  kasUrl: 'https://kas.example.test/kas',
  kasEndpoint: 'https://relay.example.test/api',
  algorithm: 'ec:secp256r1',
  attributes: ['https://example.test/attr/level/value/secret'],
  mimeType: 'text/plain',
  segmentSize: 1 << 20,
};

// A mistake in the options is a mistake that the project sees.
// @ts-expect-error kasUrl is a string
const mistaken: EncryptOptions = { kasUrl: 42 };

export async function seal(plaintext: Uint8Array): Promise<Uint8Array> {
  await init();
  return encrypt(plaintext, toEncrypt);
}

export async function open(object: Uint8Array): Promise<Uint8Array | null> {
  try {
    return await decrypt(object, toDecrypt);
  } catch (error) {
    const code: ZtdfErrorCode = (error as ZtdfError).code;
    if (code === 'kas_refused' || code === 'aborted') {
      return null;
    }
    throw error;
  }
}

export { mistaken };
