// The build of server.mjs for a server, with the package inside the bundle: Vite
// leaves the dependencies of a server out of its bundle unless it is told.
export default {
  ssr: { noExternal: true },
  build: { ssr: 'server.mjs', outDir: 'dist-server', emptyOutDir: true },
};
