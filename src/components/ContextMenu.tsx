import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

export interface ContextMenuItem {
  id: string;
  label: string;
  icon?: ReactNode;
  danger?: boolean;
  disabled?: boolean;
  dividerBefore?: boolean;
  onSelect: () => void;
}

interface ContextMenuProps {
  x: number;
  y: number;
  header?: string;
  items: ContextMenuItem[];
  onClose: () => void;
}

const MENU_MIN_WIDTH = 210;
const EDGE_MARGIN = 8;

export function ContextMenu({
  x,
  y,
  header,
  items,
  onClose,
}: ContextMenuProps) {
  const menuRef = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState<{ left: number; top: number }>({
    left: x,
    top: y,
  });

  useLayoutEffect(() => {
    const el = menuRef.current;
    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;
    const width = el && el.offsetWidth > 0 ? el.offsetWidth : MENU_MIN_WIDTH;
    const height = el && el.offsetHeight > 0 ? el.offsetHeight : items.length * 32 + 24;

    let left = x;
    let top = y;

    if (left + width > vw - EDGE_MARGIN) {
      left = Math.max(EDGE_MARGIN, x - width);
    }
    if (top + height > vh - EDGE_MARGIN) {
      top = Math.max(EDGE_MARGIN, y - height);
    }

    setPos({ left, top });
  }, [x, y, items.length]);

  useEffect(() => {
    const handleMouseDown = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        onClose();
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };

    const handleScroll = () => {
      onClose();
    };

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown);
    window.addEventListener("scroll", handleScroll, true);
    window.addEventListener("resize", handleScroll);

    return () => {
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("scroll", handleScroll, true);
      window.removeEventListener("resize", handleScroll);
    };
  }, [onClose]);

  if (typeof document === "undefined") {
    return null;
  }

  return createPortal(
    <div
      ref={menuRef}
      role="menu"
      data-testid="context-menu"
      style={{
        position: "fixed",
        top: `${pos.top}px`,
        left: `${pos.left}px`,
        minWidth: `${MENU_MIN_WIDTH}px`,
      }}
      onClick={(event) => event.stopPropagation()}
      onContextMenu={(event) => event.preventDefault()}
      className="z-[110] overflow-hidden rounded-md border border-[#2d364a] bg-[#12161f] py-1 shadow-2xl"
    >
      {header && (
        <div className="border-b border-[#222938] px-3 py-1.5 font-mono text-[11px] font-semibold text-slate-400">
          <span className="block max-w-[240px] truncate">{header}</span>
        </div>
      )}
      {items.map((item) => (
        <div key={item.id}>
          {item.dividerBefore && (
            <div className="my-1 border-t border-[#222938]" role="separator" />
          )}
          <button
            type="button"
            role="menuitem"
            data-testid={`context-menu-item-${item.id}`}
            disabled={item.disabled}
            onClick={() => {
              item.onSelect();
              onClose();
            }}
            className={`flex w-full cursor-pointer items-center gap-2 px-3 py-1.5 text-left text-xs font-medium transition disabled:cursor-not-allowed disabled:opacity-45 ${
              item.danger
                ? "text-rose-300 hover:bg-rose-500/15 hover:text-rose-200"
                : "text-slate-200 hover:bg-[#1c2230] hover:text-white"
            }`}
          >
            {item.icon && (
              <span className="shrink-0 opacity-85" aria-hidden="true">
                {item.icon}
              </span>
            )}
            <span className="truncate">{item.label}</span>
          </button>
        </div>
      ))}
    </div>,
    document.body,
  );
}
