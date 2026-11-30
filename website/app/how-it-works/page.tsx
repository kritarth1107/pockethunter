import Link from "next/link";
import { JsonLd } from "@/components/JsonLd";
import { Breadcrumbs, PageHero } from "@/components/PageHero";
import { SignalFlow } from "@/components/SignalFlow";
import { pageMeta, SITE } from "@/lib/site";

export const metadata = pageMeta({
  title: "How PocketHunter works",
  description:
    "Boot mode and live mode, from the UEFI chain or START-HERE through hashing, the device seal, and the analyzer reports.",
  path: "/how-it-works/",
});

export default function HowPage() {
  return (
    <div className="wrap prose">
      <JsonLd
        data={{
          "@context": "https://schema.org",
          "@type": "TechArticle",
          headline: "How PocketHunter works",
          url: `${SITE}/how-it-works/`,
          description:
            "How the PocketHunter collector device, boot mode, live mode and analyzer fit together.",
        }}
      />
      <Breadcrumbs items={[{ href: "/", label: "Home" }, { label: "How it works" }]} />
      <PageHero
        kicker="PH-DOC / 02"
        title="How a collection is made."
        lede="The collector asks no questions. It records the PC, copies crypto-related evidence with a SHA-256 per file, and seals the folder. If the device is attached, the device signs that seal."
      />
      <SignalFlow />

      <h2>What is written down</h2>
      <p>
        Each collection is a folder under <code>Cases/</code>, named with the computer name, a serial and the
        time. The pen-drive sheet lists <code>system.json</code> for identity, <code>live/</code> for data that
        exists only while a PC is running, <code>artifacts/</code> for copied files, <code>manifest.csv</code>{" "}
        for every SHA-256, and <code>SEAL.sha256</code>. With the device, <code>DEVICE-SEAL.json</code> holds
        the ECDSA P-256 signature, the counter and the device ID.
      </p>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">Boot mode compared with live mode</caption>
          <thead>
            <tr>
              <th scope="col"></th>
              <th scope="col">Boot mode</th>
              <th scope="col">Live mode</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">Officer&apos;s step</th>
              <td>Plug in, start the PC, choose the device in the boot menu, wait for DONE.</td>
              <td>Double-click START-HERE.exe, or one command on Linux.</td>
            </tr>
            <tr>
              <th scope="row">Suspect OS</th>
              <td>Does not start. Disks are read-only in the kernel, journals are not replayed.</td>
              <td>Already running. Evidence is read through that OS.</td>
            </tr>
            <tr>
              <th scope="row">Secure Boot</th>
              <td>Stays on: Microsoft-signed shim, then Canonical-signed GRUB and kernel.</td>
              <td>Not involved.</td>
            </tr>
            <tr>
              <th scope="row">Memory-only data</th>
              <td>Not present. Use live mode first if you need it.</td>
              <td>Running programs, connections, clipboard, Wi-Fi passwords.</td>
            </tr>
            <tr>
              <th scope="row">BitLocker / LUKS</th>
              <td>Reported, not readable without the key.</td>
              <td>Readable if already unlocked.</td>
            </tr>
            <tr>
              <th scope="row">Registry and logs</th>
              <td>Copied as files, including hive transaction logs, and parsed later.</td>
              <td>Read live. Full hives can be copied unless -nodeep is set.</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>What the signatures mean</h2>
      <p>
        The challenge message is <code>PH1|challenge|&lt;DEVICEID&gt;|&lt;nonce&gt;</code>. The seal message is{" "}
        <code>PH1|seal|&lt;DEVICEID&gt;|&lt;counter&gt;|&lt;seal&gt;|&lt;time&gt;|&lt;label&gt;</code>. The device
        signs SHA-256 of that ASCII message with ECDSA P-256 and returns a DER signature. The host supplies the
        time, because the device has no clock. The counter only increases, once per seal and once per successful
        unlock, so each signature is tied to a collection number.
      </p>
      <p>
        The analyzer checks the signature against the device public key inside the vendor-signed licence, and
        prints the result in the report and the chain of custody. The protocol document is explicit: this does
        not prove the suspect PC was honest. That PC is untrusted by definition.
      </p>

      <h2>After the drive comes back</h2>
      <p>
        The analyzer imports new collections into <code>Documents/PocketHunter/Cases</code>, checks hashes, and
        opens a browser report. Each collection can produce <code>report.html</code>, <code>report.xlsx</code>{" "}
        and <code>report.pdf</code> (case and PC details, findings, chain of custody with hashes, a
        custody-transfer log, an examiner declaration) plus <code>REPORT.sha256</code>. Case, FIR number,
        officer and notes are optional.
      </p>
      <p>
        Report sections named in the analyzer sheet: Key Findings, Wallets &amp; Extensions, Crypto Websites,
        Browser Activity, Hardware Wallets, Accounts &amp; Apps, Remote Access/VPN/Networks, Email, Software
        &amp; Execution, Network, Files of Interest, All Software. Rows for seed phrases, private keys and
        encrypted vaults are marked so an examiner sees them first.
      </p>
      <p>
        <Link href="/hardware/">Hardware behind the seal</Link> · <Link href="/software/">Software map</Link> ·{" "}
        <Link href="/getting-started/">Commands</Link>
      </p>
    </div>
  );
}
