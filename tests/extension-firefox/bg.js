// Opens runner.html from the extension's own privileged context so Selenium/geckodriver
// can attach to the moz-extension:// tab without blocked top-level driver.get() navigation.
const api = globalThis.browser || globalThis.chrome;
api.tabs.create({ url: api.runtime.getURL("runner.html") });
