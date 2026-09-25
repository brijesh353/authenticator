// Adds a right-click entry on images so a QR code already on the page can be
// imported without taking a screenshot. The image bytes are read inside the
// page (activeTab is granted by the context-menu click), handed to the
// extension through session storage, and decoded in the extension page.

const MENU_ID = "snap-authenticator-scan-image";

// Clicking the toolbar icon opens the side panel. Unlike a popup, it stays
// open while you click through a page - which is what a multi-part Google
// Authenticator export needs (screenshot, Next, screenshot, Next).
function enableSidePanel() {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
}

chrome.runtime.onInstalled.addListener(() => {
  enableSidePanel();
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID,
      title: "Scan QR code with Authenticator Code",
      contexts: ["image"],
    });
  });
});

chrome.runtime.onStartup.addListener(enableSidePanel);

async function grabImage(src) {
  try {
    const response = await fetch(src);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const blob = await response.blob();
    const dataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(blob);
    });
    return { dataUrl };
  } catch {
    // Fall back to the already-decoded <img>; this fails for cross-origin
    // images without CORS headers, which taint the canvas.
    try {
      const img = [...document.images].find((i) => i.currentSrc === src || i.src === src);
      if (!img || !img.naturalWidth) return { error: "Could not read that image." };
      const canvas = document.createElement("canvas");
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      canvas.getContext("2d").drawImage(img, 0, 0);
      return { dataUrl: canvas.toDataURL("image/png") };
    } catch {
      return {
        error: "This page does not allow reading that image. Use the screenshot button instead.",
      };
    }
  }
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_ID || !tab?.id) return;
  let pending;
  try {
    const [injection] = await chrome.scripting.executeScript({
      target: { tabId: tab.id, frameIds: [info.frameId ?? 0] },
      func: grabImage,
      args: [info.srcUrl],
    });
    pending = injection?.result?.dataUrl
      ? { dataUrl: injection.result.dataUrl }
      : { error: injection?.result?.error || "Could not read that image." };
  } catch (error) {
    pending = { error: error.message };
  }
  await chrome.storage.session.set({ pendingImage: pending });
  // The context-menu click is a user gesture, so the panel may be opened here.
  try {
    await chrome.sidePanel.open({ tabId: tab.id });
  } catch {
    await chrome.tabs.create({ url: chrome.runtime.getURL("app.html?view=tab") });
  }
});
