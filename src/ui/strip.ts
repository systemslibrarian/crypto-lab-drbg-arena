/**
 * The exhibit strip: a numbered jump menu to every exhibit and the Challenge. The numbers follow
 * the headings (01 is "Exhibit 1"), so the Live Conformance Check, which the page does not number,
 * is read as part of 01, the exhibit it follows.
 */
const EXHIBITS: ReadonlyArray<{ readonly id: string; readonly title: string }> = [
  { id: 'exhibit-1', title: 'What a DRBG Is' },
  { id: 'exhibit-2', title: 'HMAC_DRBG' },
  { id: 'exhibit-3', title: 'CTR_DRBG' },
  { id: 'exhibit-4', title: 'Hash_DRBG' },
  { id: 'exhibit-5', title: 'Statistical Output Quality' },
  { id: 'exhibit-6', title: 'Steal the state' },
  { id: 'construction-context', title: 'From a DRBG mechanism to an RBG system' },
  { id: 'entropy-routing', title: 'Which input earns entropy credit?' },
  { id: 'challenge', title: 'Challenge' },
];

export function buildExhibitStrip(): HTMLElement {
  const nav = document.createElement('nav');
  nav.className = 'exhibit-strip';
  nav.setAttribute('aria-label', 'Exhibits');
  const items = EXHIBITS.map(
    ({ id, title }, index) =>
      `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span> ${title}</a></li>`,
  );
  nav.innerHTML = `<ol role="list">${items.join('')}</ol>`;
  return nav;
}

/**
 * The exhibits are drawn after the page loads, so a link to one of them could not land on it by
 * itself. #challenge and shared programs have their own route in main.ts. #lecture-reading is the
 * address Further reading had before it moved to #further-reading.
 */
export function landOnLinkedSection(): void {
  if (location.hash === '#lecture-reading') history.replaceState(null, '', '#further-reading');
  const id = location.hash.slice(1);
  if (id === 'further-reading' || (id !== 'challenge' && EXHIBITS.some((exhibit) => exhibit.id === id))) {
    document.getElementById(id)?.scrollIntoView({ block: 'start' });
  }
}

/**
 * The strip underlines the exhibit being read: the last one whose top has passed just under the
 * sticky top bar, where a strip link lands it (scroll-margin-top is 5rem).
 */
export function trackExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const targets = links.map((link) => document.getElementById(link.hash.slice(1)));
  let frame = 0;
  const update = (): void => {
    frame = 0;
    let current = -1;
    targets.forEach((target, index) => {
      if (target && target.getBoundingClientRect().top <= 96) current = index;
    });
    links.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  window.addEventListener(
    'scroll',
    () => {
      if (!frame) frame = requestAnimationFrame(update);
    },
    { passive: true },
  );
  update();
}
