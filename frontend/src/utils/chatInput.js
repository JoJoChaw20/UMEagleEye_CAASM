// The chat box grows with what the user types, so the whole question stays visible.
// Only a very long paste (past 40% of the window) scrolls inside the box.
export const INPUT_MIN_PX = 32
export const INPUT_MAX_SHARE = 0.4

export function inputBoxSize(contentPx, windowPx) {
  const max = Math.round(windowPx * INPUT_MAX_SHARE)
  const height = Math.min(Math.max(contentPx, INPUT_MIN_PX), max)
  return { height, scroll: contentPx > max }
}
