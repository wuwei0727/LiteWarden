export const CARD_BRANDS = [
  "Amex", "Carte Blanche", "Diners Club", "Discover", "JCB", "Laser", "Maestro",
  "Mastercard", "RuPay", "Visa", "Visa Electron", "UnionPay", "Other",
];

export function cardBrandLabel(brand: string) {
  switch (brand) {
    case "Amex": return "American Express";
    case "UnionPay": return "银联";
    case "Other": return "其他";
    default: return brand;
  }
}
