// Same-origin worker bootstrap for the optional Kusto editor plugin (see README, "Editor highlighting").
// It is only used when the plugin files are present in this folder: a cross-origin worker against the CDN is
// blocked, so the worker has to load from this server. The plugin's kustoWorker.js builds the paths of its
// sibling files from baseUrl + "vs/language/kusto/", hence both the same-origin baseUrl and that layout.
self.MonacoEnvironment = {
  baseUrl: '/vendor/monaco-kusto/'
};
importScripts('/vendor/monaco-kusto/editor-workerMain.js');
