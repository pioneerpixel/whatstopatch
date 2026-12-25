/** Where the browser sends API calls. Set PUBLIC_API_BASE_URL at build time. */
export const API_BASE_URL = (import.meta.env.PUBLIC_API_BASE_URL || "http://localhost:8787").replace(/\/+$/, "");

/** False until Stripe is set up, because nobody could pay. */
export const ALERTS_ON_SALE = import.meta.env.PUBLIC_ALERTS_ON_SALE !== "false";

/** Only true when the API can send email. Without it, the recovery form would promise a message that never comes. */
export const EMAIL_RECOVERY = import.meta.env.PUBLIC_EMAIL_RECOVERY === "true";
