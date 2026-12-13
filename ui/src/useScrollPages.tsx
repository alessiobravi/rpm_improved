import { useCallback, useEffect, useRef, useState } from "react";
import { get } from "./api";

/** Loads a long list a page at a time, as it is scrolled.
 *
 *  Both screens that use this used to arrive with their rows already
 *  fetched by the panel's startup refresh — every sign-in paid for an
 *  audit log nobody had asked to see, and the page then showed a
 *  fixed slice of it with no way to reach the rest.
 *
 *  Paging is by the last row's id, not an offset: these lists grow
 *  while they are being read, and an offset would repeat rows that
 *  had been pushed down. A page that returns fewer rows than asked
 *  for is the end.
 */
export function useScrollPages<T extends { id: number }>(
  path: string, pageSize = 50,
) {
  const [rows, setRows] = useState<T[] | null>(null);
  const [done, setDone] = useState(false);
  const [loading, setLoading] = useState(false);
  const box = useRef<HTMLDivElement | null>(null);
  // Read inside the callback so it can stay stable: making it depend
  // on rows would rebuild the scroll handler on every page.
  const tail = useRef<number>(0);

  const more = useCallback(async () => {
    if (loading || done) return;
    setLoading(true);
    try {
      const sep = path.includes("?") ? "&" : "?";
      const q = `${path}${sep}limit=${pageSize}` +
        (tail.current ? `&before=${tail.current}` : "");
      const page = await get<T[]>(q);
      if (page.length) tail.current = page[page.length - 1].id;
      if (page.length < pageSize) setDone(true);
      setRows((prev) => (prev ? [...prev, ...page] : page));
    } catch {
      // Stop asking rather than spin against a failing endpoint; the
      // rows already on screen stay readable.
      setDone(true);
      setRows((prev) => prev ?? []);
    } finally {
      setLoading(false);
    }
  }, [path, pageSize, loading, done]);

  useEffect(() => { void more(); /* first page */ // eslint-disable-next-line
  }, []);

  const onScroll = useCallback(() => {
    const el = box.current;
    if (!el) return;
    // Until the box has been given a height, it is as tall as its
    // contents -- so "near the bottom" is true however much is in it,
    // and this paged the entire table on first paint. Six thousand
    // rows arrived where fifty were asked for. The inline height is
    // ScrollBox saying it has measured.
    if (!el.style.height) return;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 240) void more();
  }, [more]);

  return { rows, loading, done, box, onScroll, reload: () => {
    tail.current = 0; setDone(false); setRows(null);
  } };
}
