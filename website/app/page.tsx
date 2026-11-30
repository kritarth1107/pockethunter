import Link from "next/link";
import { JsonLd } from "@/components/JsonLd";
import { OledDemo } from "@/components/OledScreen";
import { Triad } from "@/components/Triad";
import { AUTHOR, AUTHOR_URL, REPO, SITE, pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "PocketHunter — cryptocurrency forensics for Windows, Linux and Android",
  description:
    "Plug in the PocketHunter device, collect crypto evidence from a seized PC without installing anything, and analyse it later. Windows, Linux and Android. AGPL-3.0.",
  path: "/",
  absoluteTitle: true,
});

const FINDS = [
  ["Seed phrases", "BIP-39, checksum-checked, 12–24 words, and Electrum seeds, including numbered and line-broken layouts."],
  ["Photos and scans", "Tesseract reads text in photos, screenshots and scanned PDFs on the investigator's PC. The BIP-39 checksum can resolve unclear words."],
  ["Addresses", "Bitcoin legacy, SegWit and Taproot, Ethereum/EVM with EIP-55, TRON, Litecoin, Dogecoin, Dash, Zcash, XRP, Monero, Cosmos-family, Cardano and others. Each uses its own checksum."],
  ["Wallets and keys", "WIF and hex private keys, xprv/xpub, Ethereum keystores, MetaMask-style vaults, wallet.dat, and about 40 desktop wallets and wallet CLIs."],
  ["Browser wallets", "380+ Chrome, 27 Edge and 51 Firefox extension IDs, including IDs later removed from the store, across 30+ browsers including Tor Browser."],
  ["Browser traces", "History, downloads, saved logins, cookies, bookmarks, form entries, open tabs, the site-icon cache, typed text and exchange-site storage."],
  ["Hardware wallets", "Ledger, Trezor and KeepKey traces from the registry, setupapi.dev.log, event logs and the Linux kernel journal."],
  ["Chats and remote access", "Telegram, Discord, Signal, WhatsApp, Viber, Thunderbird; AnyDesk, TeamViewer, RustDesk, UltraViewer, RDP, SSH, FileZilla, PuTTY, WinSCP; VPN and Tor configs; saved and nearby Wi-Fi."],
  ["Android", "Over USB/ADB, without root: identity, accounts, apps, usage, notifications, SMS where allowed, Wi-Fi, logs, and shared-storage photos."],
];

export default function HomePage() {
  return (
    <div className="wrap">
      <JsonLd
        data={{
          "@context": "https://schema.org",
          "@type": "SoftwareApplication",
          name: "PocketHunter",
          applicationCategory: "SecurityApplication",
          operatingSystem: "Windows, Linux, Android",
          license: "https://www.gnu.org/licenses/agpl-3.0.html",
          url: SITE,
          codeRepository: REPO,
          softwareVersion: "beta",
          description:
            "Cryptocurrency forensics for Windows, Linux and Android. A USB collector device, a collector that installs nothing, and an analyzer.",
          author: { "@type": "Person", name: AUTHOR, url: AUTHOR_URL },
          isAccessibleForFree: true,
        }}
      />
      <section className="hero">
        <p className="kicker">Field instrument · beta · AGPL-3.0</p>
        <div className="hero-grid">
          <div>
            <h1>Cryptocurrency forensics for Windows, Linux and Android.</h1>
            <p className="lede">
              Plug in the PocketHunter device, collect crypto evidence from a seized PC without installing
              anything, and analyse it later on the investigator&apos;s PC.
            </p>
            <div className="row" style={{ marginTop: "1.1rem" }}>
              <Link className="btn" href="/how-it-works/">
                How it works
              </Link>
              <Link className="btn ghost" href="/hardware/">
                Open the hardware
              </Link>
              <a className="btn ghost" href={REPO}>
                Source
              </a>
            </div>
            <p className="faint" style={{ marginTop: "1rem" }}>
              Status in this repository: beta. The firmware compiles and its host tests pass. It has not been
              run on the board yet.
            </p>
          </div>
          <OledDemo />
        </div>
      </section>

      <aside className="lawful">
        <strong>Lawful use. </strong>
        PocketHunter is intended for law-enforcement agencies, forensic examiners and owners examining their
        own devices, under proper legal authority. Collecting data from a computer you are not authorised to
        examine may be illegal.
      </aside>

      <section>
        <p className="kicker">Three parts, one collection</p>
        <h2>Device, collector, analyzer.</h2>
        <Triad />
      </section>

      <section style={{ marginTop: "2.4rem" }}>
        <p className="kicker">Two ways in, same device</p>
        <h2>Boot the PC, or collect live.</h2>
        <div className="cards">
          <article className="card">
            <span className="index-no">Boot</span>
            <h3>The PC&apos;s OS never starts</h3>
            <p>
              Pick the device in the boot menu. Secure Boot stays on. Suspect disks are mounted read-only.
              The screen ends on DONE and the PC switches off.
            </p>
          </article>
          <article className="card">
            <span className="index-no">Live</span>
            <h3>The PC is already unlocked</h3>
            <p>
              Double-click START-HERE, or one Linux command. Running programs, network connections, the
              clipboard and unlocked BitLocker volumes are only readable this way.
            </p>
          </article>
          <article className="card">
            <span className="index-no">Later</span>
            <h3>The analyzer checks the seal</h3>
            <p>
              HTML, Excel and a PDF. Every file hash is checked again. With the device, the report includes
              the ECDSA signature and the collection counter.
            </p>
          </article>
        </div>
        <p style={{ marginTop: "0.9rem" }}>
          <Link href="/how-it-works/">Walk the signal path</Link>
        </p>
      </section>

      <section style={{ marginTop: "2.4rem" }}>
        <p className="kicker">From the project README</p>
        <h2>What a collection can hold.</h2>
        <div className="find-grid">
          {FINDS.map(([title, text]) => (
            <article key={title}>
              <h3>{title}</h3>
              <p className="muted">{text}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="split" style={{ marginTop: "2.4rem" }}>
        <div>
          <p className="kicker">Honest limits</p>
          <h2>What this version does not do.</h2>
          <ul>
            <li>Not yet validated on a real Windows PC. Tested on simulated disks, virtual PCs with Secure Boot, and one real Ubuntu PC.</li>
            <li>Encrypted wallets and chat databases are copied, not decrypted.</li>
            <li>macOS is not supported. Boot mode is amd64 UEFI only.</li>
            <li>Android app-private data needs root and is not collected.</li>
            <li>The address assistant does not look up balances or transactions.</li>
          </ul>
          <p>
            <Link href="/faq/">Read the FAQ</Link> · <Link href="/getting-started/">Getting started</Link>
          </p>
        </div>
        <div className="plate">
          <img src="/brand/stacked.png" alt="PocketHunter wordmark and crosshair emblem" />
          <p className="figure-cap">
            Mark from assets/logo in the repository. Author: {AUTHOR}.{" "}
            <a href={AUTHOR_URL}>kritarthagrawal.com</a>
          </p>
        </div>
      </section>
    </div>
  );
}
