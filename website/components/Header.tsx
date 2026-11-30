"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

const LINKS = [
  ["/how-it-works/", "How it works"],
  ["/hardware/", "Hardware"],
  ["/build/", "Build"],
  ["/software/", "Software"],
  ["/getting-started/", "Start"],
  ["/faq/", "FAQ"],
];

export function Header() {
  const path = usePathname() || "/";
  const [open, setOpen] = useState(false);
  return (
    <header className="site-header">
      <div className="header-inner">
        <Link href="/" className="brand" onClick={() => setOpen(false)}>
          <img src="/brand/icon.png" alt="" width={28} height={28} />
          <img className="wordmark" src="/brand/wordmark.png" alt="PocketHunter" />
          <span className="brand-name">PocketHunter</span>
        </Link>
        <button
          className="nav-toggle"
          type="button"
          aria-expanded={open}
          aria-controls="site-nav"
          onClick={() => setOpen((v) => !v)}
        >
          {open ? "Close" : "Menu"}
        </button>
        <nav id="site-nav" className={open ? "site-nav open" : "site-nav"} aria-label="Primary">
          {LINKS.map(([href, label]) => {
            const on = href === "/hardware/" ? path.startsWith("/hardware") : path === href;
            return (
              <Link key={href} href={href} aria-current={on ? "page" : undefined} onClick={() => setOpen(false)}>
                {label}
              </Link>
            );
          })}
          <a className="nav-ext" href="https://github.com/kritarth1107/pockethunter">
            GitHub
          </a>
        </nav>
      </div>
    </header>
  );
}
