/** The ECHOINT mark: a source dot with three widening echoes. */
export function Logo({ size = 38 }: { size?: number }) {
  return (
    <span className="grid shrink-0 place-items-center rounded-xl border border-white/10 bg-[linear-gradient(160deg,#2a2a2e,#060606)] shadow-[inset_0_1px_0_rgb(255_255_255/0.12)]"
      style={{ width: size, height: size }}>
      <svg width={size * 0.58} height={size * 0.58} viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth={1.8} strokeLinecap="round">
        <circle cx={7} cy={12} r={2.2} fill="#fff" stroke="none" />
        <path d="M11.5 7.5a6.4 6.4 0 0 1 0 9" />
        <path d="M15 4.5a10.6 10.6 0 0 1 0 15" opacity={0.7} />
        <path d="M18.6 2a14.5 14.5 0 0 1 0 20" opacity={0.4} />
      </svg>
    </span>
  );
}
