const CONTAINER_DOT_CLASSES = [
  'bg-blue-500',
  'bg-emerald-500',
  'bg-amber-500',
  'bg-red-500',
  'bg-violet-500',
  'bg-cyan-500',
];

export function getCategoryDotClass(index) {
  return CONTAINER_DOT_CLASSES[index % CONTAINER_DOT_CLASSES.length];
}

export function strengthToMeta(strengthLabel) {
  const normalized = (strengthLabel || '').toLowerCase();
  if (normalized === 'strong') {
    return { score: 4, label: 'Strong', isWeak: false };
  }
  if (normalized === 'good' || normalized === 'moderate') {
    return { score: 3, label: 'Good', isWeak: false };
  }
  if (normalized === 'fair') {
    return { score: 2, label: 'Fair', isWeak: true };
  }
  if (normalized === 'weak') {
    return { score: 1, label: 'Weak', isWeak: true };
  }
  return { score: 0, label: strengthLabel || 'Unknown', isWeak: false };
}

export function formatRelativeTimestamp(isoString) {
  if (!isoString) return 'Never';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return 'Unknown';
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}
