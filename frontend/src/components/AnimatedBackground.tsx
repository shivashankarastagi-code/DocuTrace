import React from 'react';

interface AnimatedBackgroundProps {
  variant: 'landing' | 'workspace';
  routeKey?: string;
}

const ROUTE_SHIFT_MAP: Record<string, string> = {
  landing: 'translate3d(0px, 0px, 0)',
  upload: 'translate3d(-12px, 8px, 0)',
  overview: 'translate3d(10px, -6px, 0)',
  evidence: 'translate3d(-8px, -10px, 0)',
  metadata: 'translate3d(14px, 6px, 0)',
  timestamps: 'translate3d(-14px, 4px, 0)',
  signatures: 'translate3d(8px, 12px, 0)',
  malware: 'translate3d(-6px, -12px, 0)',
  reports: 'translate3d(12px, -8px, 0)',
};

interface ParticleSpec {
  id: number;
  left: string;
  top: string;
  size: number;
  dx: string;
  dy: string;
  duration: string;
  delay: string;
  minOpacity: number;
  maxOpacity: number;
}

interface GeoSpec {
  id: number;
  shape: 'square' | 'circle' | 'cross';
  left: string;
  top: string;
  size: number;
  dx: string;
  dy: string;
  r0: string;
  r1: string;
  duration: string;
  delay: string;
}

const PARTICLES: ParticleSpec[] = [
  { id: 1, left: '8%', top: '16%', size: 3, dx: '12px', dy: '-14px', duration: '5.6s', delay: '-1.2s', minOpacity: 0.1, maxOpacity: 0.24 },
  { id: 2, left: '19%', top: '68%', size: 2, dx: '-10px', dy: '-12px', duration: '6.4s', delay: '-3.1s', minOpacity: 0.08, maxOpacity: 0.2 },
  { id: 3, left: '31%', top: '28%', size: 3, dx: '14px', dy: '10px', duration: '4.9s', delay: '-0.8s', minOpacity: 0.08, maxOpacity: 0.22 },
  { id: 4, left: '44%', top: '82%', size: 2, dx: '-8px', dy: '-16px', duration: '6.8s', delay: '-2.5s', minOpacity: 0.07, maxOpacity: 0.18 },
  { id: 5, left: '56%', top: '14%', size: 4, dx: '-12px', dy: '12px', duration: '5.8s', delay: '-4.2s', minOpacity: 0.08, maxOpacity: 0.2 },
  { id: 6, left: '67%', top: '52%', size: 2, dx: '10px', dy: '-10px', duration: '4.6s', delay: '-1.9s', minOpacity: 0.1, maxOpacity: 0.24 },
  { id: 7, left: '78%', top: '24%', size: 3, dx: '-14px', dy: '8px', duration: '6.2s', delay: '-3.6s', minOpacity: 0.09, maxOpacity: 0.21 },
  { id: 8, left: '88%', top: '74%', size: 3, dx: '8px', dy: '-14px', duration: '5.3s', delay: '-0.5s', minOpacity: 0.08, maxOpacity: 0.2 },
  { id: 9, left: '14%', top: '44%', size: 2, dx: '11px', dy: '9px', duration: '6.7s', delay: '-2.1s', minOpacity: 0.07, maxOpacity: 0.18 },
  { id: 10, left: '62%', top: '86%', size: 3, dx: '-9px', dy: '-11px', duration: '5.1s', delay: '-4.4s', minOpacity: 0.09, maxOpacity: 0.22 },
  { id: 11, left: '92%', top: '38%', size: 2, dx: '-12px', dy: '-8px', duration: '6.1s', delay: '-1.4s', minOpacity: 0.07, maxOpacity: 0.19 },
  { id: 12, left: '41%', top: '48%', size: 2, dx: '9px', dy: '13px', duration: '5.5s', delay: '-2.9s', minOpacity: 0.06, maxOpacity: 0.16 },
];

const GEOMETRIC_ELEMENTS: GeoSpec[] = [
  { id: 1, shape: 'square', left: '10%', top: '20%', size: 52, dx: '10px', dy: '-14px', r0: '6deg', r1: '18deg', duration: '18s', delay: '-2s' },
  { id: 2, shape: 'circle', left: '76%', top: '16%', size: 68, dx: '-12px', dy: '10px', r0: '0deg', r1: '0deg', duration: '21s', delay: '-7s' },
  { id: 3, shape: 'square', left: '84%', top: '66%', size: 42, dx: '-8px', dy: '-12px', r0: '-8deg', r1: '6deg', duration: '16s', delay: '-4s' },
  { id: 4, shape: 'cross', left: '24%', top: '76%', size: 26, dx: '8px', dy: '-8px', r0: '0deg', r1: '14deg', duration: '19s', delay: '-9s' },
  { id: 5, shape: 'circle', left: '52%', top: '60%', size: 44, dx: '10px', dy: '10px', r0: '0deg', r1: '0deg', duration: '22s', delay: '-11s' },
];

export const AnimatedBackground: React.FC<AnimatedBackgroundProps> = ({
  variant,
  routeKey = 'landing',
}) => {
  const isLanding = variant === 'landing';
  const layerOpacity = isLanding ? 'opacity-100' : 'opacity-55';
  const particleScale = isLanding ? 1 : 0.65;
  const routeTransform = ROUTE_SHIFT_MAP[routeKey] || 'translate3d(0px, 0px, 0)';

  return (
    <div
      aria-hidden="true"
      className={`pointer-events-none fixed inset-0 z-0 overflow-hidden select-none transition-opacity duration-500 ${layerOpacity}`}
    >
      {/* A. Subtle Technical Grid with calm breathing opacity */}
      <div className="doctrace-grid-bg dt-grid-breathe absolute inset-0" />

      {/* Continuous subtle positional shift per route without unmounting */}
      <div
        className="absolute inset-0 transition-transform duration-1000 ease-out"
        style={{ transform: routeTransform }}
      >
        {/* B. 3-Layer Ambient Grey Breathing (light grey, mid-grey, soft charcoal depth) */}
        <div
          className="dt-ambient-a absolute -top-24 -left-24 h-[36rem] w-[36rem] rounded-full"
          style={{
            background: isLanding
              ? 'radial-gradient(circle, rgba(208, 208, 204, 0.44) 0%, rgba(226, 225, 220, 0.16) 42%, rgba(240, 239, 234, 0) 72%)'
              : 'radial-gradient(circle, rgba(208, 208, 204, 0.28) 0%, rgba(240, 239, 234, 0) 70%)',
          }}
        />
        <div
          className="dt-ambient-b absolute -right-24 -bottom-24 h-[38rem] w-[38rem] rounded-full"
          style={{
            background: isLanding
              ? 'radial-gradient(circle, rgba(48, 48, 48, 0.085) 0%, rgba(48, 48, 48, 0.03) 45%, rgba(240, 239, 234, 0) 74%)'
              : 'radial-gradient(circle, rgba(48, 48, 48, 0.05) 0%, rgba(240, 239, 234, 0) 72%)',
          }}
        />
        <div
          className="dt-ambient-c dt-mobile-reduce absolute top-1/3 left-1/2 h-[30rem] w-[30rem] -translate-x-1/2 rounded-full"
          style={{
            background: isLanding
              ? 'radial-gradient(circle, rgba(23, 23, 23, 0.065) 0%, rgba(48, 48, 48, 0.025) 45%, rgba(240, 239, 234, 0) 72%)'
              : 'radial-gradient(circle, rgba(23, 23, 23, 0.035) 0%, rgba(240, 239, 234, 0) 70%)',
          }}
        />

        {/* C. Faint Outlined Geometric Elements */}
        {GEOMETRIC_ELEMENTS.map((geo, idx) => {
          const mobileClass = idx % 2 === 1 ? 'dt-mobile-reduce' : '';
          const style = {
            left: geo.left,
            top: geo.top,
            width: `${geo.size}px`,
            height: `${geo.size}px`,
            '--dt-dx': geo.dx,
            '--dt-dy': geo.dy,
            '--dt-r0': geo.r0,
            '--dt-r1': geo.r1,
            '--dt-dur': geo.duration,
            '--dt-delay': geo.delay,
            '--dt-g-min': isLanding ? 0.075 : 0.045,
            '--dt-g-max': isLanding ? 0.145 : 0.085,
          } as React.CSSProperties;

          if (geo.shape === 'cross') {
            return (
              <div key={geo.id} className={`dt-geo absolute ${mobileClass}`} style={style}>
                <div className="absolute top-1/2 left-0 h-px w-full -translate-y-1/2 bg-[#303030]" />
                <div className="absolute top-0 left-1/2 h-full w-px -translate-x-1/2 bg-[#303030]" />
              </div>
            );
          }

          return (
            <div
              key={geo.id}
              className={`dt-geo absolute border border-[#303030] ${mobileClass} ${
                geo.shape === 'circle' ? 'rounded-full' : 'rounded-lg'
              }`}
              style={style}
            />
          );
        })}

        {/* D. Low-Density Breathing Monochrome Particles */}
        {PARTICLES.map((p, idx) => (
          <div
            key={p.id}
            className={`dt-particle absolute rounded-full bg-[#303030] ${
              idx % 2 === 1 ? 'dt-mobile-reduce' : ''
            }`}
            style={
              {
                left: p.left,
                top: p.top,
                width: `${p.size}px`,
                height: `${p.size}px`,
                '--dt-dx': p.dx,
                '--dt-dy': p.dy,
                '--dt-dur': p.duration,
                '--dt-delay': p.delay,
                '--dt-p-min': +(p.minOpacity * particleScale).toFixed(3),
                '--dt-p-max': +(p.maxOpacity * particleScale).toFixed(3),
              } as React.CSSProperties
            }
          />
        ))}
      </div>
    </div>
  );
};
