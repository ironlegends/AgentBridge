(() => {
  const read = document.querySelector('[data-profile="read-only"]');
  const write = document.querySelector('[data-profile="workspace-write"]');
  let requested = false;
  const timer = setInterval(async () => {
    if (!requested && !read.disabled && write.getAttribute("aria-pressed") === "true") {
      requested = true;
      read.click();
    }
    if (!requested || read.disabled || read.getAttribute("aria-pressed") !== "true") return;
    clearInterval(timer);
    const { gateway, liveProfile, settings } = await window.__TAURI__.core.invoke("get_panel_state");
    if (!gateway.live || !(gateway.native || gateway.external) || !liveProfile.connected
        || liveProfile.activeProfile !== "read-only" || liveProfile.maxProfile !== "workspace-write") return;
    // Persist a fresh witness in this disposable panel's preferences before clicking Quit.
    const theme = settings.theme === "dark" ? "light" : "dark";
    await window.__TAURI__.core.invoke("save_panel_settings", { settings: { ...settings, theme } });
    document.getElementById("settingsNavBtn").click();
    document.getElementById("quitAppBtn").click();
  }, 100);
})();
