// What the page does with the package, in the page and in a worker: starts it,
// encrypts a text for a KAS that the page asks for its key, and decrypts the
// object through the same KAS. It tells what each step came to, and the steps
// that follow a failure are not tried.
import init, { decrypt, encrypt } from '/package/ztdf.js';

const text = 'a page under a content security policy\n';

export async function run(kas) {
  const stages = {};
  let failed = false;

  async function stage(name, work) {
    if (failed) {
      stages[name] = { result: 'skipped' };
      return;
    }
    try {
      await work();
      stages[name] = { result: 'ok' };
    } catch (error) {
      failed = true;
      stages[name] = {
        result: 'failed',
        name: error?.name,
        code: error?.code,
        message: String(error?.message ?? error),
      };
    }
  }

  let object;
  await stage('init', () => init());
  await stage('encrypt', async () => {
    object = await encrypt(new TextEncoder().encode(text), {
      kasUrl: `${kas}/kas`,
      kasEndpoint: `${kas}/api`,
    });
  });
  await stage('decrypt', async () => {
    const plaintext = await decrypt(object, { kasEndpoint: `${kas}/api`, token: 'secret-token' });
    if (new TextDecoder().decode(plaintext) !== text) {
      throw new Error('the plaintext is not the one that was encrypted');
    }
  });
  return { stages, crossOriginIsolated: self.crossOriginIsolated };
}
