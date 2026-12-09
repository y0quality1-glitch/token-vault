/**
 * Every "-----BEGIN <label>----- … -----END <label>-----" block in a text, in order, found by
 * scanning with indexOf (linear time). A regular expression such as
 * /-----BEGIN X-----[\s\S]*?-----END X-----/g takes quadratic time on text that repeats the
 * BEGIN line without an END, and these texts come from requests and configuration.
 */
export function pemBlocks(text: string, label: string): string[] {
  const begin = `-----BEGIN ${label}-----`;
  const end = `-----END ${label}-----`;
  const blocks: string[] = [];
  let from = 0;
  for (;;) {
    const start = text.indexOf(begin, from);
    if (start < 0) break;
    const stop = text.indexOf(end, start + begin.length);
    if (stop < 0) break;
    blocks.push(text.slice(start, stop + end.length));
    from = stop + end.length;
  }
  return blocks;
}
