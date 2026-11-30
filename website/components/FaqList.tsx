import { FAQS } from "@/lib/faq";

export function FaqList() {
  return (
    <div className="faq">
      {FAQS.map((item) => (
        <details key={item.q}>
          <summary>{item.q}</summary>
          <p>{item.a}</p>
        </details>
      ))}
    </div>
  );
}
