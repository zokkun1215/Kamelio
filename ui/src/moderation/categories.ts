// モデレーションフラグ(通報)のカテゴリ。Rust 側の MOD_CATEGORY_* と値を揃える。
// 6/7 は緊急性の高い違法コンテンツで、管理画面でも優先表示される。

export interface ModReportCategory {
  value: number;
  label: string;
  description: string;
  urgent: boolean;
}

export const MOD_CATEGORY_RETRACT = 0;
export const MOD_CATEGORY_SPAM = 1;
export const MOD_CATEGORY_ILLEGAL = 2;
export const MOD_CATEGORY_SENSITIVE = 3;
export const MOD_CATEGORY_HARASSMENT = 4;
export const MOD_CATEGORY_OTHER = 5;
export const MOD_CATEGORY_CSAM = 6;
export const MOD_CATEGORY_NCII = 7;

export const MOD_REPORT_CATEGORIES: readonly ModReportCategory[] = [
  {
    value: MOD_CATEGORY_SPAM,
    label: "スパム",
    description: "宣伝・連投・詐欺的な勧誘など",
    urgent: false,
  },
  {
    value: MOD_CATEGORY_ILLEGAL,
    label: "違法",
    description: "法令に違反するおそれのある投稿",
    urgent: false,
  },
  {
    value: MOD_CATEGORY_CSAM,
    label: "児童の性的虐待・搾取",
    description: "児童を性的に扱う内容。緊急性が高い場合は公的機関へも通報してください",
    urgent: true,
  },
  {
    value: MOD_CATEGORY_NCII,
    label: "同意のない性的画像",
    description: "盗撮・リベンジポルノなど、同意なく晒された私的な性的画像",
    urgent: true,
  },
  {
    value: MOD_CATEGORY_SENSITIVE,
    label: "センシティブな内容",
    description: "閲覧注意が必要な表現（性的・暴力的な内容など）",
    urgent: false,
  },
  {
    value: MOD_CATEGORY_HARASSMENT,
    label: "ハラスメント",
    description: "個人への攻撃・嫌がらせ・脅迫",
    urgent: false,
  },
  {
    value: MOD_CATEGORY_OTHER,
    label: "その他",
    description: "上記に当てはまらない報告（集計されません）",
    urgent: false,
  },
];

export function modCategoryLabel(value: number): string {
  return MOD_REPORT_CATEGORIES.find((c) => c.value === value)?.label ?? "その他";
}

export function modCategoryDescription(value: number): string {
  return MOD_REPORT_CATEGORIES.find((c) => c.value === value)?.description ?? "";
}

export function isUrgentModCategory(value: number): boolean {
  return value === MOD_CATEGORY_CSAM || value === MOD_CATEGORY_NCII;
}
