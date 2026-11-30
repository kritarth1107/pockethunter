import { ArchMap } from "@/components/ArchMap";
import { JsonLd } from "@/components/JsonLd";
import { Breadcrumbs, PageHero, Sources } from "@/components/PageHero";
import { pageMeta } from "@/lib/site";

export const metadata = pageMeta({
  title: "Software architecture",
  description:
    "How PocketHunter's Go collector, boot system, PH1 device package, detect and targets tables, and analyzer fit together, including the evidence files they write.",
  path: "/software/",
});

export default function SoftwarePage() {
  return (
    <div className="wrap prose">
      <JsonLd
        data={{
          "@context": "https://schema.org",
          "@type": "TechArticle",
          headline: "PocketHunter software architecture",
          programmingLanguage: "Go",
          about: "ESP32-P4 firmware and Go collector, analyzer and boot system",
        }}
      />
      <Breadcrumbs items={[{ href: "/", label: "Home" }, { label: "Software" }]} />
      <PageHero
        kicker="PH-DOC / 05"
        title="Follow one collection through the tree."
        lede="The programs are Go. The module in this repository says go 1.27.4, and the README says no C compiler is needed for the host tools. The device itself is C on ESP-IDF. Select a package, or walk the path a collection takes."
      />
      <ArchMap />

      <h2>Evidence files</h2>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">Files inside a collection</caption>
          <thead>
            <tr>
              <th scope="col">File</th>
              <th scope="col">Role</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>system.json</td>
              <td>PC identity: name, maker, model, serial, disks, MACs, OS, accounts, encryption, Secure Boot, TPM, time zone.</td>
            </tr>
            <tr>
              <td>live/</td>
              <td>Clipboard, processes, connections, DNS cache, software, tasks, USB history. Empty of those things in boot mode, because they are not on disk.</td>
            </tr>
            <tr>
              <td>artifacts/</td>
              <td>Copied wallet, browser and user files, with original paths.</td>
            </tr>
            <tr>
              <td>manifest.csv</td>
              <td>Every copied file and its SHA-256. The analyzer reads this back and reports any change.</td>
            </tr>
            <tr>
              <td>SEAL.sha256</td>
              <td>Seals the manifest and the case file.</td>
            </tr>
            <tr>
              <td>DEVICE-SEAL.json</td>
              <td>Present when a device signed the seal: ECDSA P-256 signature, counter, device ID.</td>
            </tr>
            <tr>
              <td>case.json</td>
              <td>Holds the licence ID, licensee, expiry, and the device ID or pen-drive serial, which the reports also print.</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>Who checks the licence</h2>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">Check</th>
              <th scope="col">Collector</th>
              <th scope="col">Boot system</th>
              <th scope="col">Analyzer</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Signature matches the built-in public key</td>
              <td>yes</td>
              <td>yes</td>
              <td>yes</td>
            </tr>
            <tr>
              <td>Today is between issue and expiry, and the clock is not before the issue date</td>
              <td>yes</td>
              <td>yes</td>
              <td>yes</td>
            </tr>
            <tr>
              <td>A listed device answers the challenge</td>
              <td>yes</td>
              <td>yes</td>
              <td>—</td>
            </tr>
            <tr>
              <td>Collection signed by a listed device</td>
              <td>—</td>
              <td>—</td>
              <td>on import</td>
            </tr>
            <tr>
              <td>Production key (efuse), unless allow_dev_keys</td>
              <td>yes</td>
              <td>yes</td>
              <td>yes</td>
            </tr>
            <tr>
              <td>Pen-drive serial is listed</td>
              <td>yes</td>
              <td>—</td>
              <td>—</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>
        Existing collections always open, even after a licence expires. Importing new ones needs a valid
        licence on a release build. Source builds without <code>ENFORCE_LICENSE=1</code> do not check.
      </p>

      <h2>Boot chain files</h2>
      <p>
        <code>boot/fetch-ubuntu.sh</code> verifies each download: <code>InRelease</code> with <code>gpgv</code>{" "}
        against the Ubuntu archive keyring, <code>Packages.gz</code> against <code>InRelease</code>, every{" "}
        <code>.deb</code> against <code>Packages</code>. Nothing from those packages is modified. The exact
        versions ship as <code>PocketHunter-Boot-Components-&lt;version&gt;.txt</code>. The initrd holds static{" "}
        <code>phboot</code> and about 30 signed kernel modules, decompressed, because the signature covers the
        uncompressed file.
      </p>

      <h2>Versions and tests</h2>
      <p>
        Versions follow SemVer 2.0.0 and are computed from Conventional Commits by <code>scripts/next-version.sh</code>.
        A push to <code>main</code> publishes a beta pre-release after format check, vet, unit tests, end-to-end
        tests, a Secure Boot virtual-PC boot, and the firmware build plus its host tests. The collector&apos;s
        source default for <code>collect.Version</code> is <code>0.4.0-dev</code>; release builds inject the real
        version. The firmware tree reports <code>1.0.0</code>.
      </p>

      <h2>Third-party components</h2>
      <ul>
        <li>Velocidex regparser and evtx, Apache-2.0, for offline hives and event logs.</li>
        <li>Ubuntu&apos;s signed shim, GRUB and kernel, downloaded and verified at build time, unmodified.</li>
        <li>TinyUSB (MIT), Monocypher 4.0.3 (BSD-2-Clause / CC0), ESP-IDF (Apache-2.0).</li>
        <li>Adafruit-GFX classic 5×7 font, BSD, for the OLED. Copyright © 2012 Adafruit Industries.</li>
      </ul>
      <p>
        The program itself is AGPL-3.0-or-later, copyright © 2026 Kritarth Agrawal. If you modify it and
        distribute it, or offer it over a network, the same licence requires the modified source.
      </p>
      <Sources
        files={[
          { path: "README.md", note: "Repository layout, evidence handling, versioning" },
          { path: "docs/LICENSING.md", note: "Which component checks which licence rule" },
          { path: "docs/BOOT.md", note: "Signed boot chain" },
        ]}
      />
    </div>
  );
}
