// Only the right-click entry. Nothing here reads tabs, navigation or page content.
const api = globalThis.browser ?? globalThis.chrome

api.runtime.onInstalled.addListener(() => {
  api.contextMenus.create({ id: 'check-link', title: 'Linki Panoptes ile kontrol et', contexts: ['link'] })
})

api.contextMenus.onClicked.addListener(info => {
  if (info.menuItemId !== 'check-link' || !info.linkUrl) return
  // The address travels in the fragment, inside the extension only.
  api.windows.create({ url: api.runtime.getURL('popup.html') + '#' + encodeURIComponent(info.linkUrl), type: 'popup', width: 380, height: 520 })
})
