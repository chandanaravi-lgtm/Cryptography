import { useEffect, useRef, useState } from 'react';
import { GlobalWorkerOptions, getDocument } from 'pdfjs-dist';
import type { PDFDocumentProxy, RenderTask } from 'pdfjs-dist/types/src/display/api';
import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url';
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Loader2,
  RotateCcw,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';

GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

interface PdfPreviewProps {
  buffer: ArrayBuffer;
  filename: string;
  viewOnly?: boolean;
}

const MIN_ZOOM = 0.5;
const MAX_ZOOM = 2.5;
const ZOOM_STEP = 0.2;

export function PdfPreview({ buffer, filename, viewOnly = false }: PdfPreviewProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const pageRefs = useRef<Array<HTMLDivElement | null>>([]);
  const canvasRefs = useRef<Array<HTMLCanvasElement | null>>([]);

  const [pdfDoc, setPdfDoc] = useState<PDFDocumentProxy | null>(null);
  const [numPages, setNumPages] = useState(0);
  const [currentPage, setCurrentPage] = useState(1);
  const [zoom, setZoom] = useState(1.1);
  const [loading, setLoading] = useState(true);
  const [rendering, setRendering] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    let loadedDoc: PDFDocumentProxy | null = null;

    setLoading(true);
    setError('');
    setPdfDoc(null);
    setNumPages(0);
    setCurrentPage(1);
    pageRefs.current = [];
    canvasRefs.current = [];

    // Copy the decrypted buffer so PDF.js worker transfer never detaches preview.buffer
    const dataCopy = new Uint8Array(buffer.slice(0));
    const loadingTask = getDocument({ data: dataCopy });

    loadingTask.promise
      .then((doc) => {
        if (cancelled) {
          void doc.cleanup();
          return;
        }
        loadedDoc = doc;
        setPdfDoc(doc);
        setNumPages(doc.numPages);
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : 'Unable to parse PDF document.';
        setError(msg || 'This file is not a valid PDF document or is password-protected.');
        setLoading(false);
      });

    return () => {
      cancelled = true;
      if (loadedDoc) {
        void loadedDoc.cleanup();
      }
      void loadingTask.destroy();
    };
  }, [buffer]);

  useEffect(() => {
    if (!pdfDoc || numPages === 0) return;

    let cancelled = false;
    const renderTasks: RenderTask[] = [];
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    const renderAllPages = async () => {
      setRendering(true);
      try {
        for (let pageNumber = 1; pageNumber <= numPages; pageNumber += 1) {
          if (cancelled) break;
          const canvas = canvasRefs.current[pageNumber - 1];
          if (!canvas) continue;
          const page = await pdfDoc.getPage(pageNumber);
          if (cancelled) break;

          const viewport = page.getViewport({ scale: zoom });
          const renderViewport = page.getViewport({ scale: zoom * dpr });
          const ctx = canvas.getContext('2d');
          if (!ctx) continue;

          canvas.width = Math.ceil(renderViewport.width);
          canvas.height = Math.ceil(renderViewport.height);
          canvas.style.width = `${Math.ceil(viewport.width)}px`;
          canvas.style.height = `${Math.ceil(viewport.height)}px`;

          const task = page.render({
            canvas,
            canvasContext: ctx,
            viewport: renderViewport,
          });
          renderTasks.push(task);
          await task.promise;
        }
      } catch (err: unknown) {
        if (!cancelled) {
          const isCancel = err instanceof Error && /cancelled/i.test(err.name + ' ' + err.message);
          if (!isCancel) {
            setError('Failed to render one or more PDF pages.');
          }
        }
      } finally {
        if (!cancelled) setRendering(false);
      }
    };

    void renderAllPages();

    return () => {
      cancelled = true;
      for (const task of renderTasks) {
        task.cancel();
      }
    };
  }, [pdfDoc, numPages, zoom]);

  const handleScroll = () => {
    const container = scrollRef.current;
    if (!container || numPages <= 1) return;
    const midpoint = container.scrollTop + container.clientHeight * 0.35;
    let detected = 1;
    for (let i = 0; i < numPages; i += 1) {
      const el = pageRefs.current[i];
      if (!el) continue;
      if (el.offsetTop <= midpoint) {
        detected = i + 1;
      } else {
        break;
      }
    }
    if (detected !== currentPage) setCurrentPage(detected);
  };

  const jumpToPage = (target: number) => {
    const clamped = Math.max(1, Math.min(numPages, target));
    setCurrentPage(clamped);
    const el = pageRefs.current[clamped - 1];
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  const handleZoomOut = () => setZoom((z) => Math.max(MIN_ZOOM, Number((z - ZOOM_STEP).toFixed(2))));
  const handleZoomIn = () => setZoom((z) => Math.min(MAX_ZOOM, Number((z + ZOOM_STEP).toFixed(2))));
  const handleZoomReset = () => setZoom(1.0);

  if (loading) {
    return (
      <div className="flex min-h-[280px] flex-col items-center justify-center gap-2 text-sm text-ink-dim">
        <Loader2 className="h-6 w-6 animate-spin text-teal-glow" />
        <span>Rendering decrypted PDF pages locally…</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex min-h-[220px] flex-col items-center justify-center gap-2 px-4 text-center">
        <AlertCircle className="h-8 w-8 text-danger" />
        <p className="m-0 text-sm font-semibold text-ink">Could not preview &ldquo;{filename}&rdquo;</p>
        <p className="m-0 max-w-[440px] text-xs text-ink-dim">{error}</p>
      </div>
    );
  }

  return (
    <div
      className="flex h-full min-h-[340px] flex-col"
      onContextMenu={viewOnly ? (e) => e.preventDefault() : undefined}
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/12 bg-navy-900/90 px-3 py-2 text-xs">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={currentPage <= 1}
            onClick={() => jumpToPage(currentPage - 1)}
            aria-label="Previous page"
            className="cursor-pointer rounded border border-white/12 bg-white/5 p-1 text-ink transition hover:border-teal-glow/50 hover:text-teal-glow disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </button>
          <span className="min-w-[92px] text-center font-mono text-[11px] font-semibold text-ink">
            Page {currentPage} / {numPages}
          </span>
          <button
            type="button"
            disabled={currentPage >= numPages}
            onClick={() => jumpToPage(currentPage + 1)}
            aria-label="Next page"
            className="cursor-pointer rounded border border-white/12 bg-white/5 p-1 text-ink transition hover:border-teal-glow/50 hover:text-teal-glow disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
          {rendering && (
            <Loader2 className="ml-1 h-3.5 w-3.5 animate-spin text-teal-glow" aria-label="Rendering pages" />
          )}
        </div>

        <div className="flex items-center gap-1.5">
          {viewOnly && (
            <span className="mr-1 rounded-full bg-pink-glow/15 px-2 py-0.5 text-[10px] font-bold text-pink-glow">
              View Only
            </span>
          )}
          <button
            type="button"
            disabled={zoom <= MIN_ZOOM}
            onClick={handleZoomOut}
            aria-label="Zoom out"
            className="cursor-pointer rounded border border-white/12 bg-white/5 p-1 text-ink transition hover:border-teal-glow/50 hover:text-teal-glow disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="min-w-[46px] text-center font-mono text-[11px] font-semibold text-teal-glow">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            disabled={zoom >= MAX_ZOOM}
            onClick={handleZoomIn}
            aria-label="Zoom in"
            className="cursor-pointer rounded border border-white/12 bg-white/5 p-1 text-ink transition hover:border-teal-glow/50 hover:text-teal-glow disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={handleZoomReset}
            title="Reset zoom to 100%"
            aria-label="Reset zoom"
            className="cursor-pointer rounded border border-white/12 bg-white/5 p-1 text-ink-dim transition hover:border-teal-glow/50 hover:text-teal-glow"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div
        ref={scrollRef}
        onScroll={handleScroll}
        className="max-h-[62vh] flex-1 overflow-auto rounded-lg bg-[#050b14]/80 p-4"
      >
        <div className="flex flex-col items-center gap-4">
          {Array.from({ length: numPages }, (_, idx) => (
            <div
              key={idx}
              ref={(el) => {
                pageRefs.current[idx] = el;
              }}
              className="flex flex-col items-center gap-1.5"
            >
              <canvas
                ref={(el) => {
                  canvasRefs.current[idx] = el;
                }}
                aria-label={`${filename} page ${idx + 1}`}
                className="block rounded bg-white shadow-[0_10px_28px_rgba(0,0,0,0.55)] select-none"
              />
              <span className="font-mono text-[10px] text-ink-dim">
                Page {idx + 1} of {numPages}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
