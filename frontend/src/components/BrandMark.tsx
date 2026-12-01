/** Faceted umbrella brand mark with symmetrical rain droplets.
 * Colors read the active SPA theme variables so the mark adapts to every
 * scheme (`broadsheet` resolves to `#0088b0`, `#006786`, `#38a6cf`, `#62c5ee`),
 * paired with a warm gold finial and handle. */
export function BrandMark({
  size = 22,
  rain = true,
  className = "",
}: {
  size?: number;
  rain?: boolean;
  className?: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      aria-hidden="true"
      className={"shrink-0 " + className}
    >
      {rain && (
        <g>
          <path d="M9 10.5 L6.8 14.3 A2.2 2.2 0 0 0 9 16.5 Z" fill="var(--color-accent-400, #62c5ee)" />
          <path d="M9 10.5 L11.2 14.3 A2.2 2.2 0 0 1 9 16.5 Z" fill="var(--color-accent-500, #38a6cf)" />
          <path d="M16.5 5 L14.3 8.8 A2.2 2.2 0 0 0 16.5 11 Z" fill="var(--color-accent-400, #62c5ee)" />
          <path d="M16.5 5 L18.7 8.8 A2.2 2.2 0 0 1 16.5 11 Z" fill="var(--color-accent-500, #38a6cf)" />
          <path d="M31.5 5 L29.3 8.8 A2.2 2.2 0 0 0 31.5 11 Z" fill="var(--color-accent-400, #62c5ee)" />
          <path d="M31.5 5 L33.7 8.8 A2.2 2.2 0 0 1 31.5 11 Z" fill="var(--color-accent-500, #38a6cf)" />
          <path d="M39 10.5 L36.8 14.3 A2.2 2.2 0 0 0 39 16.5 Z" fill="var(--color-accent-400, #62c5ee)" />
          <path d="M39 10.5 L41.2 14.3 A2.2 2.2 0 0 1 39 16.5 Z" fill="var(--color-accent-500, #38a6cf)" />
        </g>
      )}
      <g transform={rain ? undefined : "translate(0 -3)"}>
        <rect x="23" y="10" width="2" height="3.5" rx="1" fill="#c88a2b" />
        <path
          d="M6 30 C8 20.5 14.5 15 22.2 14.2 C18.2 18.2 15.8 23.5 14.8 30 C11.8 28.3 8.8 28.3 6 30 Z"
          fill="var(--color-accent-700, #006786)"
        />
        <path
          d="M24 14 C20 18 17.6 23.4 16.7 30 C21 27.8 27 27.8 31.3 30 C30.4 23.4 28 18 24 14 Z"
          fill="var(--color-accent, #0088b0)"
        />
        <path
          d="M42 30 C40 20.5 33.5 15 25.8 14.2 C29.8 18.2 32.2 23.5 33.2 30 C36.2 28.3 39.2 28.3 42 30 Z"
          fill="var(--color-accent-600, #1186ac)"
        />
        <path
          d="M24 30.5 V39 A4 4 0 0 1 16 39"
          stroke="#c88a2b"
          strokeWidth="2.6"
          strokeLinecap="round"
        />
      </g>
    </svg>
  );
}

/** Decorative large faceted umbrella canopy with symmetrical rain droplets
 * designed to span above and visually shield the centered login card. */
export function LoginUmbrellaCanopy({ className = "" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 460 198"
      fill="none"
      aria-hidden="true"
      className={"pointer-events-none select-none " + className}
    >
      {/* Four symmetrical faceted rain droplets */}
      <g>
        <path d="M84 44 L69 72 A15 15 0 0 0 84 87 Z" fill="var(--color-accent-400, #62c5ee)" />
        <path d="M84 44 L99 72 A15 15 0 0 1 84 87 Z" fill="var(--color-accent-500, #38a6cf)" />
        <path d="M162 12 L148 38 A14 14 0 0 0 162 52 Z" fill="var(--color-accent-400, #62c5ee)" />
        <path d="M162 12 L176 38 A14 14 0 0 1 162 52 Z" fill="var(--color-accent-500, #38a6cf)" />
        <path d="M298 12 L284 38 A14 14 0 0 0 298 52 Z" fill="var(--color-accent-400, #62c5ee)" />
        <path d="M298 12 L312 38 A14 14 0 0 1 298 52 Z" fill="var(--color-accent-500, #38a6cf)" />
        <path d="M376 44 L361 72 A15 15 0 0 0 376 87 Z" fill="var(--color-accent-400, #62c5ee)" />
        <path d="M376 44 L391 72 A15 15 0 0 1 376 87 Z" fill="var(--color-accent-500, #38a6cf)" />
      </g>

      {/* Gold finial */}
      <rect x="225" y="42" width="10" height="17" rx="5" fill="#c88a2b" />

      {/* Left faceted canopy panel */}
      <g>
        <path
          d="M36 184 C52 116 120 70 214 65 C174 96 148 136 138 183 C106 170 68 170 36 184 Z"
          fill="var(--color-accent-700, #006786)"
        />
        <path
          d="M36 184 C52 116 120 70 214 65 L140 132 Z"
          fill="var(--color-accent-800, #004961)"
          opacity="0.45"
        />
        <path
          d="M140 132 L214 65 C174 96 148 136 138 183 Z"
          fill="var(--color-accent-600, #1186ac)"
          opacity="0.45"
        />
      </g>

      {/* Center faceted canopy panel */}
      <g>
        <path
          d="M230 64 C188 94 162 134 152 183 C196 166 264 166 308 183 C298 134 272 94 230 64 Z"
          fill="var(--color-accent, #0088b0)"
        />
        <polygon points="230,64 184,120 230,132" fill="var(--color-accent-600, #1186ac)" opacity="0.65" />
        <polygon points="230,64 276,120 230,132" fill="var(--color-accent-500, #38a6cf)" opacity="0.45" />
        <polygon points="230,132 152,183 230,170" fill="var(--color-accent-800, #004961)" opacity="0.45" />
        <polygon points="230,132 308,183 230,170" fill="var(--color-accent-700, #006786)" opacity="0.45" />
      </g>

      {/* Right faceted canopy panel */}
      <g>
        <path
          d="M424 184 C408 116 340 70 246 65 C286 96 312 136 322 183 C354 170 392 170 424 184 Z"
          fill="var(--color-accent, #0088b0)"
        />
        <path
          d="M424 184 C408 116 340 70 246 65 L320 132 Z"
          fill="var(--color-accent-500, #38a6cf)"
          opacity="0.35"
        />
        <path
          d="M320 132 L424 184 C392 170 354 170 322 183 Z"
          fill="var(--color-accent-700, #006786)"
          opacity="0.4"
        />
      </g>

      {/* Stem top connecting into the login card */}
      <rect x="226" y="173" width="8" height="25" rx="4" fill="#c88a2b" />
    </svg>
  );
}

/** Decorative gold J-hook handle emerging cleanly below the login card. */
export function LoginUmbrellaHandle({ className = "" }: { className?: string }) {
  return (
    <svg
      width="68"
      height="50"
      viewBox="0 0 68 50"
      fill="none"
      aria-hidden="true"
      className={"pointer-events-none select-none " + className}
    >
      <path d="M34 0 V30 A12 12 0 0 1 10 30" stroke="#c88a2b" strokeWidth="7" strokeLinecap="round" />
    </svg>
  );
}

