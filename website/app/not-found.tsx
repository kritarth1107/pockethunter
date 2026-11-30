import Link from "next/link";

export default function NotFound() {
  return (
    <div className="wrap page-hero">
      <p className="kicker">404</p>
      <h1>This page is not in the case file.</h1>
      <p className="lede">The address does not match a page on this site.</p>
      <p>
        <Link href="/">Back to PocketHunter</Link>
      </p>
    </div>
  );
}
