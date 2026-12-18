import * as React from "react";
import type { ReactNode } from "react";
import {
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
} from "lucide-react";
import {
  Table, TableHeader, TableRow, TableHead, TableBody, TableCell,
} from "@/components/ui/table";
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from "@/components/ui/select";
import { Button } from "@/components/ui/button";
import { ErrorState } from "@/components/ui/error-state";
import { cn } from "@/lib/utils";

export interface DataTableColumn<T = any> {
  key: string;
  title: ReactNode;
  width?: number;
  minWidth?: number;
  render?: (row: T) => ReactNode;
  align?: "left" | "right" | "center";
  /** Set when the server can order by this column; the header becomes a button. */
  sortable?: boolean;
}

/** The ordering the table is currently showing, in the server's own field names. */
export interface DataTableSort {
  field: string;
  direction: "asc" | "desc";
}

export interface PaginatedDataTableProps<T = any> {
  columns: DataTableColumn<T>[];
  rows: T[];
  total: number;
  page: number;
  pageSize: number;
  onPageChange: (p: number) => void;
  onPageSizeChange: (s: number) => void;
  storageKey: string;
  /** Keep these columns visible in narrow layouts, with the rest in a disclosure. */
  compactKeys?: readonly string[];
  emptyText?: string;
  loading?: boolean;
  /** Accessible label for the data table. */
  ariaLabel?: string;
  /**
   * True while a background refresh (e.g. polling) is in flight. Instead of
   * resetting the table to skeleton rows (which causes visible judder), the
   * existing rows stay mounted and the container is dimmed slightly.
   */
  isRefreshing?: boolean;
  /** Force skeleton rows even when data is already displayed (e.g. filter changes). */
  forceSkeleton?: boolean;
  /**
   * True when the query failed. With no rows to keep on screen the table is
   * replaced by an explicit error state — showing an empty table instead would
   * read as "no findings", which is a different and dangerous conclusion.
   */
  isError?: boolean;
  errorDescription?: string;
  onRetry?: () => void;
  skeletonRows?: number;
  /** Stable DOM id for a rendered data row, useful for deep-linking within a page. */
  getRowId?: (row: T, index: number) => string | undefined;
  getRowClassName?: (row: T, index: number) => string | undefined;
  /**
   * Enables a leading checkbox column. Selection is controlled by the caller: a
   * batch action belongs to the page that will send it, and a table that owned
   * the ids would clear them without the caller knowing. Only the rows currently
   * rendered can be selected — this is deliberately not a cross-page selection,
   * which would need the filter, not the page, to define "all".
   */
  selectable?: boolean;
  selectedIds?: string[];
  onSelectedChange?: (ids: string[]) => void;
  /** Accessible name for a row's checkbox, e.g. the asset value. */
  getRowLabel?: (row: T, index: number) => string;
  /** Current ordering and its change handler; absent means headers are static. */
  sort?: DataTableSort | null;
  onSortChange?: (sort: DataTableSort) => void;
}

//: The largest page the API will return (`MAX_PAGE_SIZE` in
//: `backend/app/schemas/common.py`). Repeated here rather than fetched because a
//: table must not need a request to know how it may page; the backend's
//: pagination-contract test reads this file and fails when the two disagree.
const MAX_PAGE_SIZE = 200;

//: Offered page sizes. The list ends at the server's own bound: it used to end at
//: `10000`, and every list endpoint answered that option with HTTP 422, which the
//: operator saw as a table that could not load at all.
const PAGE_SIZE_OPTIONS = [10, 20, 50, MAX_PAGE_SIZE] as const;
const RESIZE_HANDLE_WIDTH = 6;
//: The widest a column may be dragged or arrowed to. A bound rather than
//: `Math.max` alone: the handle is a focusable widget and a widget whose value
//: has no maximum cannot describe itself to assistive technology.
const MAX_COLUMN_WIDTH = 640;

const compactQuery = "(max-width: 1023px)";
function watchWidth(update: () => void) {
  const media = window.matchMedia?.(compactQuery);
  media?.addEventListener("change", update);
  return () => media?.removeEventListener("change", update);
}

export function PaginatedDataTable<T = any>({
  columns,
  rows,
  total,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  storageKey,
  ariaLabel = "Data table",
  compactKeys,
  emptyText = "No items",
  loading = false,
  isRefreshing = false,
  forceSkeleton = false,
  skeletonRows = 8,
  isError = false,
  errorDescription,
  onRetry,
  getRowId,
  getRowClassName,
  selectable = false,
  selectedIds = [],
  onSelectedChange,
  getRowLabel,
  sort = null,
  onSortChange,
}: PaginatedDataTableProps<T>) {
  const narrow = React.useSyncExternalStore(watchWidth, () => !!window.matchMedia?.(compactQuery).matches);
  const pages = Math.max(0, Math.ceil(total / pageSize));

  /**
   * Move off a page the result no longer has.
   *
   * A delete on the last page is the reachable case: 15 rows over two pages, the
   * operator is on page 2 and removes its only row, and the server answers page 2
   * of a one-page result with no rows. The table then renders its empty state —
   * "No assets match the current filters" about a filter that still matches 14 —
   * and the footer reads "16–15 of 15". The parent owns `page`, so the table asks
   * it to move rather than describing a page that is not there. `pages === 0` is
   * deliberately ignored: that is what a placeholder or a still-loading page looks
   * like, and clamping it would fight the page the operator is loading.
   */
  React.useEffect(() => {
    if (pages > 0 && page > pages) onPageChange(pages);
  }, [pages, page, onPageChange]);
  const selected = React.useMemo(() => new Set(selectedIds), [selectedIds]);
  const rowKey = (row: T, index: number): string =>
    getRowId?.(row, index) ?? String((row as any)?.id ?? index);
  const allVisibleSelected =
    rows.length > 0 && rows.every((row, index) => selected.has(rowKey(row, index)));
  const someVisibleSelected = rows.some((row, index) =>
    selected.has(rowKey(row, index)),
  );

  function toggleAll() {
    if (!onSelectedChange) return;
    if (allVisibleSelected) {
      const visible = new Set(rows.map((row, index) => rowKey(row, index)));
      onSelectedChange(selectedIds.filter((id) => !visible.has(id)));
    } else {
      const next = new Set(selectedIds);
      rows.forEach((row, index) => next.add(rowKey(row, index)));
      onSelectedChange([...next]);
    }
  }

  function toggleRow(row: T, index: number) {
    if (!onSelectedChange) return;
    const id = rowKey(row, index);
    onSelectedChange(
      selected.has(id)
        ? selectedIds.filter((selectedId) => selectedId !== id)
        : [...selectedIds, id],
    );
  }

  /**
   * The sentence a screen reader hears after the ordering changes.
   *
   * `aria-sort` on the `<th>` describes the state, but the state it describes is
   * not what the operator is focused on: the button is, and a change to an
   * ancestor's attribute is not announced. The label carries the direction too,
   * and this live region says the whole sentence, so the answer to "did that
   * click do anything, and which way?" does not depend on re-reading the header.
   */
  const [announcement, setAnnouncement] = React.useState("");

  function changeSort(column: DataTableColumn<T>) {
    if (!onSortChange || !column.sortable) return;
    // A first click asks ascending, the second reverses the same field. The
    // server's default (`created_at desc`) is therefore reachable by asking
    // descending explicitly, never by a third state the UI only implies.
    const direction: "asc" | "desc" =
      sort?.field === column.key && sort.direction === "asc" ? "desc" : "asc";
    setAnnouncement(
      `Sorted by ${String(column.title)}, ${direction === "asc" ? "ascending" : "descending"}.`,
    );
    onSortChange({ field: column.key, direction });
  }

  const [colWidths, setColWidths] = React.useState<Record<string, number>>(() => {
    if (typeof window === "undefined") return {};
    try {
      const raw = localStorage.getItem(storageKey);
      if (raw) return JSON.parse(raw);
    } catch {}
    return {};
  });

  React.useEffect(() => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(colWidths));
    } catch {}
  }, [colWidths, storageKey]);

  const resizingRef = React.useRef<{ key: string; startX: number; startWidth: number } | null>(null);

  const onMouseDown = React.useCallback((e: React.MouseEvent, key: string, currentWidth: number) => {
    e.preventDefault();
    resizingRef.current = { key, startX: e.clientX, startWidth: currentWidth };
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
  }, []);

  React.useEffect(() => {
    const onMouseMove = (e: MouseEvent) => {
      const r = resizingRef.current;
      if (!r) return;
      const delta = e.clientX - r.startX;
      const col = columns.find(c => c.key === r.key);
      const minW = col?.minWidth ?? 60;
      const newW = Math.min(MAX_COLUMN_WIDTH, Math.max(minW, r.startWidth + delta));
      setColWidths(prev => ({ ...prev, [r.key]: newW }));
    };
    const onMouseUp = () => {
      if (resizingRef.current) {
        resizingRef.current = null;
        document.body.style.cursor = "";
        document.body.style.userSelect = "";
      }
    };
    document.addEventListener("mousemove", onMouseMove);
    document.addEventListener("mouseup", onMouseUp);
    return () => {
      document.removeEventListener("mousemove", onMouseMove);
      document.removeEventListener("mouseup", onMouseUp);
    };
  }, [columns]);

  function getColWidth(col: DataTableColumn<T>): number {
    if (colWidths[col.key]) return colWidths[col.key];
    return col.width ?? 150;
  }

  //: A table that renders rows it already holds (the breach details list) is
  //: handed a page size larger than any API page. That value is shown, never
  //: offered: it is a client-side page, not a request parameter.
  const sizeOptions = React.useMemo(() => {
    const options: number[] = [...PAGE_SIZE_OPTIONS];
    if (!options.includes(pageSize)) options.push(pageSize);
    return options.sort((a, b) => a - b);
  }, [pageSize]);

  const pageNumbers = React.useMemo(() => {
    if (pages <= 0) return [];
    const window = 2;
    const result: (number | "...")[] = [];
    let start = Math.max(1, page - window);
    let end = Math.min(pages, page + window);
    if (start > 1) {
      result.push(1);
      if (start > 2) result.push("...");
    }
    for (let i = start; i <= end; i++) result.push(i);
    if (end < pages) {
      if (end < pages - 1) result.push("...");
      result.push(pages);
    }
    return result;
  }, [page, pages]);

  // Keep already-rendered rows mounted during background refreshes: only show
  // the skeleton on the initial load (or when explicitly forced). This prevents
  // the "page reload" judder caused by periodic polling.
  const hasData = rows.length > 0;
  const showSkeleton = loading && (forceSkeleton || !hasData);

  const SkeletonRow = (
    <TableRow>
      {selectable && <TableCell style={{ width: 44 }}><div className="h-4 w-4 rounded bg-muted animate-pulse" /></TableCell>}
      {columns.map(c => (
        <TableCell key={c.key} style={{ width: getColWidth(c), minWidth: c.minWidth ?? 60 }}>
          <div className="h-5 w-full rounded animate-pulse bg-muted" style={{ maxWidth: c.width ? c.width * 0.8 : undefined }} />
        </TableCell>
      ))}
    </TableRow>
  );

  if (isError && !hasData) {
    return (
      <ErrorState
        title="Could not load this list"
        description={
          errorDescription ??
          "The data could not be retrieved, so this table is not showing an empty result set."
        }
        onRetry={onRetry}
      />
    );
  }

  return (
    <div className="flex flex-col gap-3">
      {/* The ordering the page is now showing, announced once per change. */}
      <p className="sr-only" role="status">
        {announcement}
      </p>
      {narrow && compactKeys && !selectable && !onSortChange ? (
        <div aria-busy={isRefreshing || showSkeleton} className="space-y-3">
          {showSkeleton ? (
            <div className="h-32 rounded-md bg-muted animate-pulse" />
          ) : rows.length === 0 ? (
            <p className="rounded-md border p-4 text-sm text-muted-foreground">{emptyText}</p>
          ) : (
            <>
              {columns.filter(col => col.key === "select").map(col => (
                <label key={col.key} className="flex items-center gap-2 text-sm">{col.title} Select page</label>
              ))}
              <ul aria-label={ariaLabel} className="space-y-3">
                {rows.map((row, index) => {
                  const details = columns.filter(col => !compactKeys.includes(col.key));
                  const field = (col: DataTableColumn<T>) => (
                    <div key={col.key} className="min-w-0 space-y-1">
                      <dt className="text-xs text-muted-foreground">{col.key === "select" ? "Select" : col.title}</dt>
                      <dd className="max-w-full overflow-x-auto [overflow-wrap:anywhere]">
                        {col.render ? col.render(row) : (row as any)[col.key]}
                      </dd>
                    </div>
                  );
                  return (
                    <li key={rowKey(row, index)} id={getRowId?.(row, index)}
                      className={cn("rounded-lg border p-3 text-sm space-y-3", getRowClassName?.(row, index))}>
                      <dl className="space-y-2">
                        {columns.filter(col => compactKeys.includes(col.key)).map(field)}
                      </dl>
                      {details.length > 0 && (
                        <details className="border-t pt-2">
                          <summary className="cursor-pointer font-medium text-primary">More details</summary>
                          <dl className="mt-3 space-y-2">{details.map(field)}</dl>
                        </details>
                      )}
                    </li>
                  );
                })}
              </ul>
            </>
          )}
        </div>
      ) : (
      <div className="relative">
        <div className="pointer-events-none absolute right-0 top-0 bottom-0 z-10 w-8 bg-gradient-to-l from-background to-transparent sm:hidden" aria-hidden="true" />
        <div
          aria-busy={isRefreshing}
          className={cn(
            "rounded-md border transition-opacity duration-300 overflow-x-auto",
            isRefreshing && hasData && "opacity-70"
          )}
        >
        <Table aria-label={ariaLabel} style={{ tableLayout: "fixed" }}>
          <TableHeader>
            <TableRow>
              {selectable && (
                <TableHead style={{ width: 44, minWidth: 44 }}>
                  <input
                    type="checkbox"
                    className="h-4 w-4 accent-primary align-middle"
                    aria-label="Select all rows on this page"
                    checked={allVisibleSelected}
                    disabled={rows.length === 0}
                    ref={(element) => {
                      // `indeterminate` is a DOM property, not an attribute: it
                      // is how a partial page selection is shown without
                      // claiming that every row is selected.
                      if (element) {
                        element.indeterminate = someVisibleSelected && !allVisibleSelected;
                      }
                    }}
                    onChange={toggleAll}
                  />
                </TableHead>
              )}
              {columns.map(col => {
                const w = getColWidth(col);
                const sorted = sort?.field === col.key;
                return (
                  <TableHead
                    key={col.key}
                    style={{ width: w, minWidth: col.minWidth ?? 60 }}
                    aria-sort={
                      sorted ? (sort.direction === "asc" ? "ascending" : "descending") : undefined
                    }
                    className={cn(
                      "relative",
                      col.align === "right" && "text-right",
                      col.align === "center" && "text-center"
                    )}
                  >
                    <div
                      className={cn(
                        col.align === "right" && "flex justify-end",
                        col.align === "center" && "flex justify-center"
                      )}
                    >
                      {col.sortable && onSortChange ? (
                        <button
                          type="button"
                          onClick={() => changeSort(col)}
                          aria-label={
                            sorted && sort
                              ? `Sort by ${String(col.title)}, currently ${
                                  sort.direction === "asc" ? "ascending" : "descending"
                                }`
                              : `Sort by ${String(col.title)}`
                          }
                          className="inline-flex items-center gap-1 hover:text-foreground"
                        >
                          {col.title}
                          {sorted &&
                            (sort.direction === "asc" ? (
                              <ArrowUp className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <ArrowDown className="h-3 w-3" aria-hidden="true" />
                            ))}
                        </button>
                      ) : (
                        col.title
                      )}
                    </div>
                    {/* A focusable `separator` is a widget: without a value and
                        its bounds, the arrow keys change a width the user cannot
                        read out. The bounds are the column's own minimum and the
                        widest the table allows. */}
                    <div
                      role="separator"
                      aria-label={`Resize ${String(col.title)} column`}
                      aria-orientation="vertical"
                      aria-valuenow={Math.round(w)}
                      aria-valuemin={col.minWidth ?? 60}
                      aria-valuemax={MAX_COLUMN_WIDTH}
                      aria-valuetext={`${Math.round(w)} pixels`}
                      tabIndex={0}
                      onMouseDown={(e) => onMouseDown(e, col.key, w)}
                      onKeyDown={(e) => {
                        if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
                        e.preventDefault();
                        const delta = e.key === "ArrowRight" ? 16 : -16;
                        const minW = col.minWidth ?? 60;
                        setColWidths(prev => ({
                          ...prev,
                          [col.key]: Math.min(MAX_COLUMN_WIDTH, Math.max(minW, w + delta)),
                        }));
                      }}
                      className="absolute top-0 right-0 h-full cursor-col-resize select-none touch-none z-10 hover:bg-primary/30 transition-colors"
                      style={{ width: RESIZE_HANDLE_WIDTH }}
                    />
                  </TableHead>
                );
              })}
            </TableRow>
          </TableHeader>
          <TableBody>
            {showSkeleton && Array.from({ length: skeletonRows }).map((_, i) => (
              <React.Fragment key={i}>{SkeletonRow}</React.Fragment>
            ))}
            {!showSkeleton && rows.length === 0 && (
              <TableRow>
                <TableCell colSpan={columns.length + (selectable ? 1 : 0)} className="py-12 text-left text-muted-foreground">
                  <div className="sticky left-0 inline-block max-w-xl whitespace-normal px-4">
                    {emptyText}
                  </div>
                </TableCell>
              </TableRow>
            )}
            {!showSkeleton && rows.map((row: any, ri) => (
              <TableRow key={getRowId?.(row, ri) ?? row.id ?? ri} id={getRowId?.(row, ri)} className={getRowClassName?.(row, ri)}>
                {selectable && (
                  <TableCell style={{ width: 44 }}>
                    <input
                      type="checkbox"
                      className="h-4 w-4 accent-primary align-middle"
                      aria-label={`Select ${getRowLabel?.(row, ri) ?? rowKey(row, ri)}`}
                      checked={selected.has(rowKey(row, ri))}
                      onChange={() => toggleRow(row, ri)}
                    />
                  </TableCell>
                )}
                {columns.map(col => (
                  <TableCell
                    key={col.key}
                    style={{ width: getColWidth(col), minWidth: col.minWidth ?? 60 }}
                    className={cn(
                      col.align === "right" && "text-right",
                      col.align === "center" && "text-center"
                    )}
                  >
                    {col.render ? col.render(row) : (row as any)[col.key]}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
        </div>
      </div>

      )}

      <div className="flex flex-col lg:flex-row lg:flex-wrap items-center justify-between gap-3 px-1">
        <div className="flex flex-wrap justify-center items-center gap-2 text-sm text-muted-foreground">
          <span>Items per page:</span>
          <Select
            value={String(pageSize)}
            onValueChange={(v) => {
              const n = Number(v);
              onPageSizeChange(n);
              // A page number that existed under the old size may not exist under
              // the new one, so the first page is where a resize starts.
              onPageChange(1);
            }}
          >
            <SelectTrigger className="w-[80px] h-8" aria-label="Items per page">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {sizeOptions.map(s => (
                <SelectItem key={s} value={String(s)}>
                  {s > MAX_PAGE_SIZE ? "All" : s}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <span className="hidden sm:inline">
            {total > 0 ? (
              <>
                Showing{" "}
                <span className="font-medium text-foreground">
                  {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, total)}
                </span>{" "}
                of <span className="font-medium text-foreground">{total}</span>
              </>
            ) : (
              <>0 of <span className="font-medium text-foreground">{total}</span></>
            )}
          </span>
        </div>

        <div className="flex items-center gap-1">
          <Button
            variant="outline"
            size="icon"
            className="h-8 w-8"
            onClick={() => onPageChange(1)}
            disabled={page <= 1 || pages === 0}
            aria-label="First page"
          >
            <ChevronsLeft className="h-4 w-4" />
          </Button>
          <Button
            variant="outline"
            size="icon"
            className="h-8 w-8"
            onClick={() => onPageChange(page - 1)}
            disabled={page <= 1 || pages === 0}
            aria-label="Previous page"
          >
            <ChevronLeft className="h-4 w-4" />
          </Button>

          <div className="flex flex-wrap justify-center items-center gap-0.5 mx-1">
            {pageNumbers.map((pn, i) =>
              pn === "..." ? (
                <span key={`e${i}`} className="px-2 text-xs text-muted-foreground">…</span>
              ) : (
                <Button
                  key={pn}
                  variant={pn === page ? "default" : "outline"}
                  size="sm"
                  className="h-8 min-w-[32px] px-2 text-xs"
                  aria-current={pn === page ? "page" : undefined}
                  onClick={() => onPageChange(pn)}
                >
                  {pn}
                </Button>
              )
            )}
          </div>

          <Button
            variant="outline"
            size="icon"
            className="h-8 w-8"
            onClick={() => onPageChange(page + 1)}
            disabled={pages === 0 || page >= pages}
            aria-label="Next page"
          >
            <ChevronRight className="h-4 w-4" />
          </Button>
          <Button
            variant="outline"
            size="icon"
            className="h-8 w-8"
            onClick={() => onPageChange(pages)}
            disabled={pages === 0 || page >= pages}
            aria-label="Last page"
          >
            <ChevronsRight className="h-4 w-4" />
          </Button>
        </div>
      </div>
    </div>
  );
}
