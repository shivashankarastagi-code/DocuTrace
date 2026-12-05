import type { Variants } from 'framer-motion';

export const EASE_PREMIUM: [number, number, number, number] = [0.22, 1, 0.36, 1];

export const PAGE_TRANSITION = {
  initial: { opacity: 0, y: 8 },
  animate: { opacity: 1, y: 0 },
  exit: { opacity: 0, y: -6 },
  transition: { duration: 0.22, ease: EASE_PREMIUM },
};

export const SECTION_VARIANTS: Variants = {
  hidden: { opacity: 0, y: 10 },
  visible: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.28, ease: EASE_PREMIUM },
  },
};

export const STAGGER_CONTAINER: Variants = {
  hidden: { opacity: 0 },
  visible: {
    opacity: 1,
    transition: {
      staggerChildren: 0.045,
      delayChildren: 0.02,
    },
  },
};

export const STAGGER_ITEM: Variants = {
  hidden: { opacity: 0, y: 8 },
  visible: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.24, ease: EASE_PREMIUM },
  },
};

export const BUTTON_TAP_PROPS = {
  whileHover: { y: -1, scale: 1.01 },
  whileTap: { y: 0.5, scale: 0.985 },
  transition: { duration: 0.16, ease: EASE_PREMIUM },
};
