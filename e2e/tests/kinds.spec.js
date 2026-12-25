import { test, expect, createAccount, toList, openItem, unlock } from './helpers.js';

const leaf = (page) => page.getByRole('region', { name: 'Isi' });
const list = (page) => page.getByRole('region', { name: 'Daftar item' });
const field = (page, label) => leaf(page).getByLabel(label, { exact: true });

async function newItem(page, kind) {
  await page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Tambah' }).click();
  await page.getByRole('group', { name: 'Jenis item' }).getByRole('button', { name: kind }).click();
}

test('keeps a card, and shows it the way it is printed', async ({ page, server }) => {
  await createAccount(page, server);
  await newItem(page, 'Kartu');
  await expect(field(page, 'Username')).toBeHidden();
  await field(page, 'Nama').fill('BCA debit');
  await field(page, 'Nomor kartu').fill('4111 1111 1111 1112');
  await field(page, 'Nama di kartu').fill('BUDI SANTOSO');
  await expect(leaf(page).getByText('Sepertinya ada angka yang salah.')).toBeVisible();
  await field(page, 'Nomor kartu').fill('4111 1111 1111 1111');
  await field(page, 'Berlaku sampai').fill('kapan-kapan');
  await expect(leaf(page).getByText('Sepertinya ada angka yang salah.')).toBeHidden();
  await field(page, 'Kode keamanan').fill('123');
  await field(page, 'PIN').fill('246810');
  await page.getByRole('button', { name: 'Simpan item' }).click();
  await expect(page.getByRole('alert')).toContainText('Tanggal berlaku kartunya tidak terbaca.');
  await field(page, 'Berlaku sampai').fill('0799');
  await page.getByRole('button', { name: 'Simpan item' }).click();
  await expect(page.getByRole('heading', { name: 'BCA debit' })).toBeVisible();

  // Nothing but the last digits is on the page before somebody asks for it.
  await expect(leaf(page).getByText('07/99')).toBeVisible();
  await expect(leaf(page)).toContainText('1111');
  await expect(leaf(page)).not.toContainText(/1111\s*1111|246810/);
  await page.getByRole('button', { name: 'Lihat nomor kartu' }).click();
  const groups = page.locator('.squares .group');
  await expect(groups).toHaveCount(4);
  expect((await groups.allInnerTexts()).map((text) => text.replace(/\s/g, ''))).toEqual(['4111', '1111', '1111', '1111']);
  await page.getByRole('button', { name: 'Sembunyikan nomor kartu' }).click();
  await expect(groups).toHaveCount(0);

  // It stays hidden in the form, and what is not touched there stays the same.
  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  await expect(field(page, 'Nomor kartu')).toHaveAttribute('type', 'password');
  await expect(field(page, 'Nomor kartu')).toHaveValue('4111 1111 1111 1111');
  await expect(field(page, 'Berlaku sampai')).toHaveValue('07/99');
  await field(page, 'Berlaku sampai').fill('01/24');
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(leaf(page).getByText('Kartu ini sudah tidak berlaku.')).toBeVisible();
  await server.cli('login', '--server', server.url, '--email', 'budi@example.com');
  expect(JSON.parse(await server.cli('get', 'BCA debit', '--json'))).toMatchObject({
    type: 'card', details: { number: '4111111111111111', holder: 'BUDI SANTOSO', expires: '2024-01', code: '123', pin: '246810' },
  });

  await toList(page);
  await expect(list(page).getByText('Visa \u2022\u2022\u2022\u2022 1111')).toBeVisible();
  await expect(list(page).getByRole('button', { name: 'Salin nomor kartu BCA debit' })).toBeVisible();
  expect(server.leftovers()).not.toContain('4111111111111111');
});

test('keeps what forms ask about a person, and finds it by its kind', async ({ page, server }) => {
  await createAccount(page, server);
  await newItem(page, 'Identitas');
  await field(page, 'Nama').fill('Data diri');
  await field(page, 'Nama lengkap').fill('Budi Santoso');
  await field(page, 'NIK').fill('3174000000000001');
  await field(page, 'Tanggal lahir').fill('1990-07-21');
  await field(page, 'Alamat').fill('Jl. Mawar No. 5\n\nJakarta Selatan');
  await page.getByRole('button', { name: 'Simpan item' }).click();
  await expect(page.getByRole('heading', { name: 'Data diri' })).toBeVisible();
  await expect(leaf(page).getByText('21 Juli 1990')).toBeVisible();
  await expect(leaf(page).getByText('Jl. Mawar No. 5\nJakarta Selatan')).toBeVisible();
  await expect(leaf(page)).not.toContainText('3174000000000001');
  await expect(leaf(page).getByText('NPWP')).toBeHidden(); // it was left empty

  await newItem(page, 'Catatan');
  await expect(field(page, 'NIK')).toBeHidden();
  await field(page, 'Nama').fill('Wifi');
  await page.getByRole('button', { name: 'Simpan item' }).click();
  await expect(page.getByRole('heading', { name: 'Wifi' })).toBeVisible();
  await toList(page);
  const filters = page.getByRole('group', { name: 'Saring daftar' });
  await expect(filters.getByRole('button', { name: 'Kartu' })).toBeHidden(); // there is none
  await filters.getByRole('button', { name: 'Identitas' }).click();
  await expect(list(page).getByRole('listitem')).toHaveCount(1);
  await filters.getByRole('button', { name: 'Catatan' }).click();
  await expect(list(page).getByRole('link', { name: 'Wifi' })).toBeVisible();
  await filters.getByRole('button', { name: 'Semua' }).click();
  await page.getByLabel('Cari', { exact: true }).fill('santoso');
  await expect(list(page).getByRole('listitem')).toHaveCount(1);

  // It is still there after a reload, for the form as well.
  await page.reload();
  await unlock(page);
  await openItem(page, 'Data diri');
  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  await expect(field(page, 'Tanggal lahir')).toHaveValue('1990-07-21');
  await expect(page.getByRole('group', { name: 'Jenis item' })).toBeHidden();
});
