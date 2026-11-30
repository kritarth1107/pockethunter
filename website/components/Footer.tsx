import { AUTHOR, AUTHOR_URL, REPO, SECURITY_EMAIL } from "@/lib/site";

export function Footer() {
  return (
    <footer className="site-footer">
      <div className="wrap footer-grid">
        <div>
          <strong>PocketHunter</strong>
          <p>
            Cryptocurrency forensics for Windows, Linux and Android. Free software under the GNU
            Affero General Public License v3.0. Copyright © 2026 {AUTHOR}.
          </p>
          <p className="faint">
            The device firmware compiles and its host tests pass. It has not been run on the board yet.
          </p>
        </div>
        <div>
          <p>
            <a href={REPO}>GitHub · kritarth1107/pockethunter</a>
          </p>
          <p>
            <a href={AUTHOR_URL}>{AUTHOR}</a>
          </p>
          <p>
            <a href={`mailto:${SECURITY_EMAIL}`}>Security: {SECURITY_EMAIL}</a>
          </p>
        </div>
        <div>
          <p>Intended for lawful examinations under proper legal authority.</p>
          <p>
            <a href="/getting-started/">Getting started</a>
            <br />
            <a href="/hardware/wiring/">Wiring and BOM</a>
            <br />
            <a href="/faq/">FAQ</a>
          </p>
        </div>
      </div>
    </footer>
  );
}
