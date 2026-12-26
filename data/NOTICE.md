# Where this data comes from

The files in `vulns/` contain text and numbers from the sources below. The rights to that text stay with the people who wrote it.
Each `plain_summary` field is one sentence quoted from the description, picked automatically.

- **Vendors.** `vendor_notices` holds short quotes from the vendors' own advisories, each with a link to the original.
- **CVE List.** Copyright © 1999–2026, The MITRE Corporation. Under the
  [CVE terms of use](https://www.cve.org/Legal/TermsOfUse), this license has to stay with every copy:

  > CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright
  > license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common
  > Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's
  > copyright designation and this license in any such copy.

- **[GitHub Advisory Database](https://github.com/advisories)**, licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Lists and alerts show one sentence of a description.
- **[National Vulnerability Database](https://nvd.nist.gov/).** This product uses data from the NVD API but is not endorsed or
  certified by the NVD.
- **[CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**, a work of the
  US government. `state/kev-by-product.json` lists its newest entries for each product.
- **[EPSS](https://www.first.org/epss/)** scores by FIRST.
