// The types of items, and what only cards or only identities have. The keys are those of
// Parts in internal/client/kinds.go.

const digits = { inputmode: 'numeric' };

export const kinds = {
  login: { label: 'Login', parts: [] },
  note: { label: 'Catatan', parts: [] },
  card: { label: 'Kartu', parts: [
    { key: 'number', label: 'Nomor kartu', hidden: true, props: digits },
    { key: 'holder', label: 'Nama di kartu' },
    { key: 'expires', label: 'Berlaku sampai', props: digits, hint: 'Bulan dan tahun seperti di kartu, misalnya 07/28.' },
    { key: 'code', label: 'Kode keamanan', hidden: true, props: digits, hint: 'Tiga atau empat angka, biasanya di belakang kartu.' },
    { key: 'pin', label: 'PIN', hidden: true, props: digits },
  ] },
  identity: { label: 'Identitas', parts: [
    { key: 'full_name', label: 'Nama lengkap' },
    { key: 'national_id', label: 'NIK', hidden: true, props: digits },
    { key: 'birth_date', label: 'Tanggal lahir', props: { type: 'date' } },
    { key: 'phone', label: 'Telepon', props: { inputmode: 'tel' } },
    { key: 'email', label: 'Email', props: { inputmode: 'email' } },
    { key: 'address', label: 'Alamat', tag: 'textarea', props: { rows: 3 } },
    { key: 'tax_id', label: 'NPWP', hidden: true },
    { key: 'passport', label: 'Nomor paspor', hidden: true },
    { key: 'license', label: 'Nomor SIM', hidden: true },
  ] },
};

/** A card number in the groups that it is printed in. */
export const cardGroups = (number) => (/^3[47]\d{13}$/.test(number)
  ? [number.slice(0, 4), number.slice(4, 10), number.slice(10)] : number.match(/.{1,4}/gu) ?? []);

/** Whether a card number has a mistake in it, going by the check digit at its end. */
export function mistyped(number) {
  const all = [...number.replace(/\D/g, '')].map(Number).reverse();
  const sum = all.reduce((total, digit, i) => total + (i % 2 ? 2 * digit - (digit > 4 ? 9 : 0) : digit), 0);
  return all.length >= 12 && sum % 10 !== 0; // before that, somebody is still writing
}

/** An expiry date as it is on the card: 07/28 for 2028-07. */
export const shownExpiry = (stored) => stored.replace(/^\d\d(\d\d)-(\d\d)$/, '$2/$1');

/** Whether a card has expired. It is good for all of its last month. */
export function expired(stored) {
  const [year, month] = stored.split('-').map(Number);
  return new Date(year, month) <= new Date();
}
