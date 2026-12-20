import init, { decrypt, encrypt } from '@linagora/ztdf';

await init();
document.title = typeof encrypt === 'function' && typeof decrypt === 'function' ? 'ready' : 'broken';
