// ISO 3166-1 alpha-2 codes by region, for the GeoIP alias. The names come from the browser (Intl.DisplayNames) in the
// language of the page, so there is nothing to translate here. "EU" is the group of member states, not a continent.
const split = (codes: string) => codes.split(" ");

export const COUNTRY_REGIONS = {
  europe: split("AD AL AT AX BA BE BG BY CH CY CZ DE DK EE ES FI FO FR GB GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SJ SK SM UA VA XK"),
  asia: split("AE AF AM AZ BD BH BN BT CN GE HK ID IL IN IO IQ IR JO JP KG KH KP KR KW KZ LA LB LK MM MN MO MV MY NP OM PH PK PS QA SA SG SY TH TJ TL TM TR TW UZ VN YE"),
  africa: split("AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW KE KM LR LS LY MA MG ML MR MU MW MZ NA NE NG RE RW SC SD SH SL SN SO SS ST SZ TD TG TN TZ UG YT ZA ZM ZW"),
  north_america: split("AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN KY LC MF MQ MS MX NI PA PM PR SV SX TC TT US VC VG VI"),
  south_america: split("AR BO BR CL CO EC FK GF GY PE PY SR UY VE"),
  oceania: split("AS AU CK FJ FM GU KI MH MP NC NF NR NU NZ PF PG PN PW SB TK TO TV UM VU WF WS"),
  eu: split("AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK"),
} as const;

export type CountryRegion = keyof typeof COUNTRY_REGIONS;

export const COUNTRY_CODES: string[] = Array.from(new Set(Object.entries(COUNTRY_REGIONS).filter(([region]) => region !== "eu").flatMap(([, codes]) => codes))).sort();

export function countryName(code: string, locale: string): string {
  try {
    return new Intl.DisplayNames([locale], { type: "region" }).of(code) ?? code;
  } catch {
    return code;
  }
}
