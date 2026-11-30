import Link from "next/link";

export function Breadcrumbs({ items }: { items: { href?: string; label: string }[] }) {
  return (
    <nav className="crumbs" aria-label="Breadcrumb">
      <ol>
        {items.map((item, i) => (
          <li key={item.label}>
            {item.href && i < items.length - 1 ? (
              <Link href={item.href}>{item.label}</Link>
            ) : (
              <span aria-current="page">{item.label}</span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}

export function PageHero({
  kicker,
  title,
  lede,
}: {
  kicker: string;
  title: string;
  lede: string;
}) {
  return (
    <header className="page-hero">
      <p className="kicker">{kicker}</p>
      <h1>{title}</h1>
      <p className="lede">{lede}</p>
    </header>
  );
}

export function HardwareNav({ current }: { current: string }) {
  const items = [
    ["/hardware/", "overview", "Overview"],
    ["/hardware/board/", "board", "Board"],
    ["/hardware/storage/", "storage", "Storage"],
    ["/hardware/display/", "display", "Display"],
    ["/hardware/usb/", "usb", "USB & PH1"],
    ["/hardware/wiring/", "wiring", "Wiring & BOM"],
  ];
  return (
    <nav className="subnav" aria-label="Hardware">
      {items.map(([href, id, label]) => (
        <Link key={id} href={href} aria-current={current === id ? "page" : undefined}>
          {label}
        </Link>
      ))}
    </nav>
  );
}

export function Sources({ files }: { files: { path: string; note: string }[] }) {
  return (
    <aside className="callout">
      <strong>Where this page gets its facts</strong>
      <ul>
        {files.map((f) => (
          <li key={f.path}>
            <a href={`https://github.com/kritarth1107/pockethunter/blob/main/${f.path}`}>{f.path}</a>
            {" — "}
            {f.note}
          </li>
        ))}
      </ul>
    </aside>
  );
}
