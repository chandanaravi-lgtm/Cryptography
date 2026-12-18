import { useEffect, useState } from 'react';

interface CarouselProps {
  seedOffset: number;
}

const PALETTES: Array<[string, string, string]> = [
  ['#0c2236', '#163654', '#00ffd5'],
  ['#16314d', '#0a1f33', '#ff4ecd'],
  ['#0e2030', '#1d3b57', '#00bfa5'],
];

const CAPTIONS = ['SECURE CHANNEL', 'AES-256 SESSION', 'AUTHENTICATED LINK'];

function CarouselSlideSvg({ seed }: { seed: number }) {
  const [c1, c2, acc] = PALETTES[seed % PALETTES.length];
  const gradientId = `carousel-grad-${seed}`;

  return (
    <svg
      viewBox="0 0 1000 320"
      preserveAspectRatio="xMidYMid slice"
      className="h-full w-full"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor={c1} />
          <stop offset="100%" stopColor={c2} />
        </linearGradient>
      </defs>
      <rect width="1000" height="320" fill={`url(#${gradientId})`} />
      {Array.from({ length: 18 }).map((_, i) => {
        const x = (i * 61 + seed * 37) % 1000;
        const y = (i * 53 + seed * 19) % 320;
        const r = 4 + (i % 4) * 2;
        return (
          <circle
            key={i}
            cx={x}
            cy={y}
            r={r}
            fill={acc}
            opacity={0.08 + (i % 5) * 0.04}
          />
        );
      })}
      <g stroke={acc} strokeWidth="1.4" opacity="0.5">
        <path d="M150,260 L300,160 L460,220 L620,120 L800,200" fill="none" />
      </g>
      <circle cx="620" cy="120" r="6" fill={acc} />
      <circle cx="300" cy="160" r="6" fill={acc} />
      <text
        x="50"
        y="60"
        fontFamily="monospace"
        fontSize="14"
        fill={acc}
        opacity="0.8"
      >
        {`KEY_EXCHANGE :: NODE_${seed + 1}`}
      </text>
    </svg>
  );
}

export function Carousel({ seedOffset }: CarouselProps) {
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setActiveIndex((prev) => (prev + 1) % 3);
    }, 3200);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <div className="carousel-bg relative h-[220px] w-full overflow-hidden sm:h-[320px]">
      {[0, 1, 2].map((i) => (
        <div
          key={i}
          className={`absolute inset-0 flex items-center justify-center transition-opacity duration-[1200ms] ease-in-out ${
            i === activeIndex ? 'opacity-100' : 'opacity-0'
          }`}
        >
          <CarouselSlideSvg seed={i + seedOffset} />
          <div className="absolute bottom-[18px] left-1/2 -translate-x-1/2 rounded-full border border-white/12 bg-[#060c16]/55 px-3.5 py-1.5 font-mono text-xs tracking-[2px] text-teal-glow whitespace-nowrap">
            {CAPTIONS[i]}
          </div>
        </div>
      ))}
    </div>
  );
}
