// The build of a page that imports the installed package: Vite finds the module
// that the package's glue names, and emits it as an asset of the page.
export default {
  root: 'page',
  base: './',
  build: { outDir: '../dist', emptyOutDir: true },
};
