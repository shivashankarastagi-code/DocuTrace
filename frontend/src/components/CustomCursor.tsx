import React, { useEffect, useRef, useState } from 'react';

const TRAIL_COUNT = 4;

const INTERACTIVE_SELECTOR =
  'button, a, [role="button"], input, select, textarea, summary, label[for], [data-interactive="true"]';

export const CustomCursor: React.FC = () => {
  const [enabled, setEnabled] = useState(false);

  const followerRef = useRef<HTMLDivElement | null>(null);
  const rippleRef = useRef<HTMLDivElement | null>(null);
  const trailRefs = useRef<(HTMLDivElement | null)[]>([]);

  useEffect(() => {
    if (typeof window === 'undefined') return;

    const finePointerMq = window.matchMedia('(pointer: fine)');
    const reducedMotionMq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const isTouchCapable =
      'ontouchstart' in window && !finePointerMq.matches;

    const evaluate = () => {
      setEnabled(finePointerMq.matches && !reducedMotionMq.matches && !isTouchCapable);
    };

    evaluate();
    finePointerMq.addEventListener('change', evaluate);
    reducedMotionMq.addEventListener('change', evaluate);

    return () => {
      finePointerMq.removeEventListener('change', evaluate);
      reducedMotionMq.removeEventListener('change', evaluate);
    };
  }, []);

  useEffect(() => {
    if (!enabled) return;

    let rafId = 0;
    let visible = false;
    let interactive = false;
    let pressed = false;
    let overDark = false;

    let targetX = -100;
    let targetY = -100;
    let currentX = -100;
    let currentY = -100;

    const trailPositions = Array.from({ length: TRAIL_COUNT }, () => ({
      x: -100,
      y: -100,
    }));

    let rippleTimer = 0;

    const handleMouseMove = (e: MouseEvent) => {
      targetX = e.clientX;
      targetY = e.clientY;

      if (!visible) {
        currentX = targetX;
        currentY = targetY;
        for (const tp of trailPositions) {
          tp.x = targetX;
          tp.y = targetY;
        }
        visible = true;
      }

      const targetEl = e.target as HTMLElement | null;
      interactive = Boolean(targetEl?.closest(INTERACTIVE_SELECTOR));
      overDark = Boolean(
        targetEl?.closest('aside, header, pre, [data-dark-surface="true"]')
      );
    };

    const handleMouseLeave = () => {
      visible = false;
      interactive = false;
      pressed = false;
    };

    const handleMouseDown = (e: MouseEvent) => {
      pressed = true;
      const ripple = rippleRef.current;
      if (ripple) {
        ripple.style.transition = 'none';
        ripple.style.opacity = '0.45';
        ripple.style.transform = `translate3d(${e.clientX}px, ${e.clientY}px, 0) translate(-50%, -50%) scale(0.45)`;
        // Force style flush cleanly for one-shot ripple expansion
        void ripple.offsetWidth;
        ripple.style.transition =
          'transform 340ms cubic-bezier(0.22, 1, 0.36, 1), opacity 340ms ease-out';
        ripple.style.opacity = '0';
        ripple.style.transform = `translate3d(${e.clientX}px, ${e.clientY}px, 0) translate(-50%, -50%) scale(1.65)`;
        window.clearTimeout(rippleTimer);
        rippleTimer = window.setTimeout(() => {
          if (rippleRef.current) rippleRef.current.style.opacity = '0';
        }, 360);
      }
    };

    const handleMouseUp = () => {
      pressed = false;
    };

    const renderFrame = () => {
      // Smooth eased interpolation
      currentX += (targetX - currentX) * 0.2;
      currentY += (targetY - currentY) * 0.2;

      const follower = followerRef.current;
      if (follower) {
        const scale = pressed ? 0.78 : interactive ? 1.45 : 1;
        follower.style.opacity = visible ? '1' : '0';
        follower.style.transform = `translate3d(${currentX}px, ${currentY}px, 0) translate(-50%, -50%) scale(${scale})`;

        if (overDark) {
          follower.style.borderColor = interactive
            ? 'rgba(240, 239, 234, 0.75)'
            : 'rgba(208, 208, 204, 0.45)';
          follower.style.backgroundColor = interactive
            ? 'rgba(240, 239, 234, 0.1)'
            : 'transparent';
        } else {
          follower.style.borderColor = interactive
            ? 'rgba(23, 23, 23, 0.7)'
            : 'rgba(48, 48, 48, 0.38)';
          follower.style.backgroundColor = interactive
            ? 'rgba(23, 23, 23, 0.06)'
            : 'transparent';
        }
      }

      // Short fading trail (moves only when pointer moves, settles cleanly)
      let prevX = currentX;
      let prevY = currentY;
      for (let i = 0; i < TRAIL_COUNT; i += 1) {
        const tp = trailPositions[i];
        tp.x += (prevX - tp.x) * 0.34;
        tp.y += (prevY - tp.y) * 0.34;
        prevX = tp.x;
        prevY = tp.y;

        const el = trailRefs.current[i];
        if (el) {
          const dist = Math.hypot(targetX - tp.x, targetY - tp.y);
          const motionAlpha = Math.min(1, dist / 18);
          const baseAlpha = ((TRAIL_COUNT - i) / TRAIL_COUNT) * 0.22;
          el.style.opacity = visible ? String(baseAlpha * motionAlpha) : '0';
          el.style.transform = `translate3d(${tp.x}px, ${tp.y}px, 0) translate(-50%, -50%)`;
          el.style.backgroundColor = overDark ? '#F0EFEA' : '#303030';
        }
      }

      rafId = window.requestAnimationFrame(renderFrame);
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    document.addEventListener('mouseleave', handleMouseLeave);
    window.addEventListener('mousedown', handleMouseDown, { passive: true });
    window.addEventListener('mouseup', handleMouseUp, { passive: true });
    rafId = window.requestAnimationFrame(renderFrame);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.clearTimeout(rippleTimer);
      window.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseleave', handleMouseLeave);
      window.removeEventListener('mousedown', handleMouseDown);
      window.removeEventListener('mouseup', handleMouseUp);
    };
  }, [enabled]);

  if (!enabled) return null;

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-[9999] overflow-hidden select-none"
    >
      {/* Short monochrome cursor trail */}
      {Array.from({ length: TRAIL_COUNT }).map((_, i) => (
        <div
          key={i}
          ref={(el) => {
            trailRefs.current[i] = el;
          }}
          className="fixed top-0 left-0 rounded-full"
          style={{
            width: `${4 - i * 0.5}px`,
            height: `${4 - i * 0.5}px`,
            opacity: 0,
            willChange: 'transform, opacity',
          }}
        />
      ))}

      {/* Restrained click ripple */}
      <div
        ref={rippleRef}
        className="fixed top-0 left-0 h-8 w-8 rounded-full border border-[#303030]/60"
        style={{
          opacity: 0,
          willChange: 'transform, opacity',
        }}
      />

      {/* Smooth cursor follower ring (keeps native cursor visible) */}
      <div
        ref={followerRef}
        className="fixed top-0 left-0 h-7 w-7 rounded-full border transition-[width,height,border-color,background-color] duration-150"
        style={{
          opacity: 0,
          willChange: 'transform, opacity',
        }}
      />
    </div>
  );
};
