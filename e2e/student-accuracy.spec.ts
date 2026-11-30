import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('seed width, startup validation and sample entropy remain scoped', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await expect(page.locator('#conformance-status')).toContainText('3 startup cases');
  const panel = page.locator('section[aria-labelledby="conformance-title"]');
  await expect(panel).toContainText('one fixed no-reseed case per algorithm');
  await expect(panel).toContainText('second Generate result');

  await page.locator('#ctr-entropy').fill('ff');
  await page.locator('#ctr-generate').click();
  const note = page.locator('#ctr-seed-note');
  await expect(note).toContainText('entropy upper bound of 8 bits');
  await expect(note).toContainText('actual entropy is unknown');
  await expect(note).toContainText('384-bit seed width');
  await expect(note).toContainText('256-bit maximum security strength');

  await page.locator('#stat-run-all').click();
  await expect(page.locator('#entropy-note')).toContainText('four of each byte and reaches 8.00');
  await expect(page.locator('#entropy-note')).toContainText('average about 7.81');

  const scan = await new AxeBuilder({ page }).include('#ctr-seed-note').include('#entropy-note').include('#conformance-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(scan.violations).toEqual([]);
});
