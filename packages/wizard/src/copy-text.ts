/**
 * Verbatim user-facing texts required by PRODUCT_SPEC 8–9 and A-64 (Steps 4–6).
 * Kept in one module so both the server/UI and tests verify exact spec wording.
 */

// Step 4: Second copy (A-64 §3)
export const STEP4_FAT32_REFUSAL =
  "This drive uses FAT32, which can't hold files of 4 GB or larger, so BackThought can't keep a safe copy on it. Choose another drive, or reformat this one as NTFS or exFAT. Reformatting erases everything on it.";

export const STEP4_SAME_DISK_WARNING =
  'This folder is on the same physical disk as your vault. If that disk fails, you lose both copies.';

export const STEP4_UNKNOWN_DISK_WARNING =
  "BackThought couldn't tell whether this is a separate disk. Continue only if you know it is.";

export const STEP4_SKIP_WARNING =
  'You have one copy of your vault. If this disk fails, your data is gone. You can add a second copy later.';

export const STEP4_MODE_A_LABEL = 'Coming in a later version';

// Step 5: People and consent — verbatim excerpts from docs/PRODUCT_SPEC.md section 9
export const SPEC9_BASIS_LABELS = {
  'exported-by-them': 'they exported it and gave it to me',
  'parent-or-guardian': 'I am their parent or guardian',
  'shared-conversation': 'my own copy of a shared conversation',
  'other': 'Other (describe the basis in the note below)',
} as const;

export const SPEC9_LEGAL_NOTICE =
  "The product gives no legal advice. The docs point out that recording calls and storing other people's messages is regulated differently in different places, and that the user is responsible for their own use.";

export const SPEC9_ERASURE_LIMIT =
  "The person who asked cannot check the erasure themselves: the vault's owner holds the keys. BackThought provides a technical property, not proof to a third party.";

export const SPEC9_CHILD_PROMPT_RULE =
  '`child`-tier data is excluded from model prompts unless the user turns that on per collection.';

// Step 6: First import (A-64 §5)
export const STEP6_WALKTHROUGH: readonly string[] = [
  'Open takeout.google.com and sign in to the account you want to export.',
  'Choose "Deselect all", then select only the products listed below.',
  'Choose "Next step", then "Export once" and ".zip".',
  'Google emails you when it\'s ready. This can take hours or days, and you can close BackThought while you wait.',
  'Download every part before the link expires. Keep all parts in one folder.',
  'Paste the path to that file or folder here.',
];

export const STEP6_SHIPPED_PRODUCTS: readonly { readonly name: string; readonly format: string }[] = [
  { name: 'Contacts', format: 'vCard (.vcf)' },
  { name: 'Calendar', format: 'iCalendar (.ics)' },
  { name: 'Mail', format: 'mbox (.mbox)' },
];

export const STEP6_STALE_COPY_WARNING = 'Your import is not on your second copy yet';
