"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import type { AdminRole } from "@/lib/admin-types";
import { searchSections } from "@/lib/navigation";
import { NavIcon } from "@/components/ui/nav-icon";

export function CommandSearch({ role }: { role: AdminRole }) {
  const router = useRouter();
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const [open, setOpen] = useState(false);
  const matches = open ? searchSections(role, query) : [];
  const current = Math.min(selected, matches.length - 1);

  function show() {
    const modal = dialog.current;
    if (!modal || modal.open || document.querySelector("dialog[open]")) return;
    setOpen(true);
    setQuery("");
    setSelected(0);
    modal.showModal();
    input.current?.focus();
  }

  useEffect(() => {
    function hotkey(event: KeyboardEvent) {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.shiftKey) return;
      if (!(event.ctrlKey || event.metaKey) || (event.code !== "KeyK" && event.key.toLowerCase() !== "k")) return;
      if (document.querySelector("dialog[open]") && !dialog.current?.open) return;
      event.preventDefault();
      if (dialog.current?.open) dialog.current.close();
      else show();
    }
    window.addEventListener("keydown", hotkey);
    return () => window.removeEventListener("keydown", hotkey);
  }, []);

  useEffect(() => {
    if (open && current >= 0) list.current?.children[current]?.scrollIntoView({ block: "nearest" });
  }, [current, query, open]);

  function visit(index: number) {
    const item = matches[index];
    if (!item) return;
    dialog.current?.close();
    router.push(item.href);
  }

  return <>
    <button className="pauk-finder" ref={trigger} type="button" aria-label="Поиск по разделам"
      aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k" onClick={show}>
      <NavIcon name="search" width={18} height={18} />
      <span>Поиск по разделам</span><kbd>Ctrl K</kbd>
    </button>
    <dialog className="pauk-palette" ref={dialog} aria-label="Поиск по разделам"
      onClose={() => {
        setOpen(false);
        setQuery("");
        if (document.activeElement === document.body) trigger.current?.focus({ preventScroll: true });
      }}
      onClick={event => {
        if (event.target !== event.currentTarget) return;
        const bounds = event.currentTarget.getBoundingClientRect();
        if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom)
          event.currentTarget.close();
      }}>
      <div className="pauk-palette-input">
        <NavIcon name="search" width={22} height={22} />
        <input aria-label="Найти раздел" placeholder="Найти раздел" ref={input}
          role="combobox" aria-expanded={open} aria-controls="pauk-pages" aria-autocomplete="list"
          aria-activedescendant={current >= 0 ? "pauk-page-" + current : undefined}
          autoComplete="off" maxLength={100} spellCheck={false} value={query}
          onChange={event => { setSelected(0); setQuery(event.target.value); }}
          onKeyDown={event => {
            if (event.nativeEvent.isComposing || !matches.length) return;
            if (event.key === "Enter") {
              event.preventDefault();
              visit(current);
            } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
              event.preventDefault();
              const jump = event.key === "ArrowDown" ? 1 : -1;
              setSelected((current + jump + matches.length) % matches.length);
            }
          }} />
        <button type="button" aria-label="Закрыть поиск" onClick={() => dialog.current?.close()}>×</button>
      </div>
      <div className="pauk-results" ref={list} id="pauk-pages" role="listbox" aria-label="Разделы панели">
        {matches.map((item, index) => <div key={item.href} role="option" aria-selected={current === index}
          id={"pauk-page-" + index} onClick={() => visit(index)}>
          <NavIcon name={item.icon} width={18} height={18} />
          <span>{item.label}</span><small>{item.section}</small>
        </div>)}
      </div>
      {open && !matches.length && <p className="pauk-no-results" role="status">Такого раздела нет. Попробуйте другое название.</p>}
      <div className="pauk-palette-foot" aria-hidden="true"><span>↑ ↓ Выбрать</span><span>Enter Открыть</span><span>Esc Закрыть</span></div>
    </dialog>
  </>;
}
