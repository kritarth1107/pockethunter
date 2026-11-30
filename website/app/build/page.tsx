import { BuildGuide } from "@/components/BuildGuide";
import { JsonLd } from "@/components/JsonLd";
import { Breadcrumbs, PageHero, Sources } from "@/components/PageHero";
import { DEV_STEPS, PROD_STEPS } from "@/lib/build-steps";
import { pageMeta, SITE } from "@/lib/site";

export const metadata = pageMeta({
  title: "Build and provision a collector device",
  description:
    "Build the ESP32-P4 firmware, wire the OLED, flash a development board, lay out the microSD card, and — only when you mean it — burn the production eFuses.",
  path: "/build/",
});

function howTo(name: string, steps: { title: string; body: string }[]) {
  return {
    "@type": "HowTo",
    name,
    totalTime: undefined,
    step: steps.map((s, i) => ({
      "@type": "HowToStep",
      position: i + 1,
      name: s.title,
      text: s.body,
    })),
  };
}

export default function BuildPage() {
  return (
    <div className="wrap prose">
      <JsonLd
        data={{
          "@context": "https://schema.org",
          "@graph": [
            {
              ...howTo("Build a PocketHunter development board", DEV_STEPS),
              url: `${SITE}/build/`,
            },
            howTo("Provision a production PocketHunter device", PROD_STEPS),
          ],
        }}
      />
      <Breadcrumbs items={[{ href: "/", label: "Home" }, { label: "Build" }]} />
      <PageHero
        kicker="PH-DOC / 04"
        title="Build the device the repository describes."
        lede="Two tracks. A development board can be flashed, given a software key, and used to try the protocol. A production device burns eFuses that cannot be cleared. Progress checkboxes stay in this browser only."
      />
      <BuildGuide />
      <h2>What “done” does not mean</h2>
      <p>
        The firmware README&apos;s unverified list is still open: High-Speed enumeration on Windows, macOS and
        Linux, UEFI boot from partition 1 on real PCs, SD bring-up at 4-bit 40 MHz with the board&apos;s 51 kΩ
        pull-ups, OLED contrast and address, eFuse signing on real v3.x silicon, and the provisioning script
        against a real chip (only a dry-run on virtual eFuses was run). Passing <code>make -C firmware/test</code>{" "}
        does not close that list.
      </p>
      <p>
        Officer steps — boot menu keys, START-HERE, the analyzer — are on{" "}
        <a href="/getting-started/">Getting started</a>, not in this provisioning sequence.
      </p>
      <Sources
        files={[
          { path: "firmware/README.md", note: "Docker build, flash, OLED wiring, card tool" },
          { path: "firmware/tools/PROVISIONING.md", note: "Release image and eFuse order" },
          { path: "docs/LICENSING.md", note: "Issuing a device licence" },
        ]}
      />
    </div>
  );
}
