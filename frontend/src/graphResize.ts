/** Coalesce split-pane resize notifications into one canvas update per frame. */
export function observeGraphResize(
  element: HTMLElement,
  graph: { resize: () => unknown },
) {
  let frame = 0;
  const observer = new ResizeObserver(() => {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      graph.resize();
      frame = 0;
    });
  });
  observer.observe(element);
  return () => { observer.disconnect(); cancelAnimationFrame(frame); };
}
