// Modified by Gwen Stacy on 2026-12-31. See NOTICE.
// Parse only literal words and foreground pipelines / lists. Any other
// syntax goes to review. Quoted glob characters stay literal.
function literalCommands(line) {
  const commands = [];
  let piped = false, needsCommand = false;
  let argv = [], word = '', quote = '', started = false;
  function flush() {
    if (started) argv.push(word);
    started = false;
    word = '';
  }
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (/[\x00-\x08\x0a-\x1f\x7f$`{}<>()\\]/.test(ch)) return [];
    if (quote) {
      if (ch === quote) quote = '';
      else word += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      started = true;
    } else if (ch === ' ' || ch === '\t') {
      flush();
    } else if (';&|'.includes(ch)) {
      flush();
      if (!argv.length || commands.length >= 32) return [];
      commands.push({ argv, piped });
      argv = [];
      piped = ch === '|' && line[i + 1] !== '|';
      needsCommand = ch !== ';';
      if ((ch === '&' || ch === '|') && line[i + 1] === ch) i++;
      else if (ch === '&') return [];
    } else {
      if (/[*?\[]/.test(ch) || (!started && ch === '~')) return [];
      if (!started && ch === '#') break;
      started = true;
      word += ch;
    }
  }
  if (quote) return [];
  flush();
  if (needsCommand && !argv.length) return [];
  if (argv.length) commands.push({ argv, piped });
  return commands.length <= 32 ? commands : [];
}

const review = Object.freeze({ kind: 'review' });

// Only the forms below may reach exemption or a cache lookup. Filesystem
// predicates are supplied by the caller, so parsing has no I/O.
export function classifyCommand(line, { read, directory, tree, protectedName, rgConfigured, git }) {
  const commands = literalCommands(line);
  if (!commands.length) return review;
  const gitOption = /^(?:--(?:oneline|short|branch|porcelain(?:=v[12])?|stat|cached|staged|name-only|name-status|no-color|no-patch|no-ext-diff|no-textconv|show-current|show-toplevel|all|list|graph|decorate|no-decorate|max-count=\d+)|-[0-9]+|-[abrsuvp]+|-n\d+|--$)$/;
  function safe({ argv: [bin, ...rest], piped }) {
    if (bin === 'date' && rest.some(a => a.includes('s'))) return false;
    if (/^(pwd|whoami|id|uname|date|true|false)$/.test(bin)) return rest.every(a => /^-[asrmu]+$/.test(a));
    if (bin === 'echo') return true;
    if (/^(node|git|python3)$/.test(bin) && rest.length === 1 && rest[0] === '--version') return true;
    if (bin === 'git') {
      if (!git?.()) return false;
      const sub = rest.shift();
      if (!/^(status|diff|log|show|branch|rev-parse|ls-files|ls-tree|describe|blame)$/.test(sub)) return false;
      if (sub === 'branch' && !rest.every(a => ['-a', '--all', '-r', '-v', '--list', '--show-current'].includes(a))) return false;
      return rest.every(a => a.startsWith('-') ? gitOption.test(a) :
        /^(?:HEAD(?:~\d+)?|[0-9a-f]{7,40})$/.test(a) || read(a) || directory(a));
    }
    if (bin === 'ls') return rest.every(a => /^(-[alhAF1tSr]+|--color=(?:auto|never|always)|--)$/.test(a) || read(a) || directory(a));
    if (/^(cat|head|tail|wc|nl|stat|md5sum|sha1sum|sha256sum|diff|cmp)$/.test(bin)) {
      while (rest.length && rest[0].startsWith('-')) {
        const flag = rest.shift();
        if (flag === '--') break;
        // Check mode opens paths supplied by the list, not just the named file.
        if (bin.endsWith('sum') && flag.includes('c')) return false;
        if (/^(head|tail)$/.test(bin) && /^-[nc]$/.test(flag) && /^\d+$/.test(rest[0])) rest.shift();
        else if (!/^(?:-[nc]?\d+|-[nlwbcumq]+)$/.test(flag)) return false;
      }
      return (rest.length > 0 || piped) && rest.every(a => !a.startsWith('-') && read(a));
    }
    if (/^(rg|grep)$/.test(bin)) {
      if (bin === 'rg' && rgConfigured) return false;
      // Only valueless switches. In rg, -r consumes the next argument.
      const switches = bin === 'rg' ? /^-[inFvwxH]+$/ : /^-[inFvwxrH]+$/;
      let recursive = false;
      while (switches.test(rest[0])) {
        const flags = rest.shift();
        if (flags.includes('r')) recursive = true;
      }
      const search = p => tree(p, bin === 'rg');
      if (!rest.length || rest.shift().startsWith('-')) return false;
      return rest.length ? rest.every(p => !p.startsWith('-') && search(p)) :
        (piped && !recursive) || ((bin === 'rg' || recursive) && search('.'));
    }
    if (bin === 'find') {
      const root = rest[0]?.startsWith('-') ? '.' : rest.shift() ?? '.';
      if (!tree(root)) return false;
      while (rest.length) {
        const flag = rest.shift();
        if (flag === '-print' || flag === '-print0') continue;
        if (flag === '-type' && /^[fd]$/.test(rest.shift())) continue;
        if (flag === '-maxdepth' && /^\d+$/.test(rest.shift())) continue;
        if (['-name','-iname'].includes(flag) && rest.length && !/[\/]/.test(rest[0]) && !protectedName(rest.shift())) continue;
        return false;
      }
      return true;
    }
    return false;
  }
  if (commands.every(safe)) return { kind: 'exempt', rule: 'literal' };
  if (commands.length !== 1) return review;
  const [bin, ...rest] = commands[0].argv;
  if (/^(uptime|nproc|arch|free)$/.test(bin) && (!rest.length || (bin === 'free' && rest.join(' ') === '-h')))
    return { kind: 'lookup', stateless: true };
  const flags = {
    file: /^-[biL]+$/, strings: /^-[ad]+$/, du: /^-[shb]+$/, xxd: /^-[pg]+$/, od: /^-[bcx]+$/,
    base64: /^-w\d+$/, sort: /^-[nru]+$/, uniq: /^-[cdu]+$/, realpath: /^-[em]+$/, readlink: /^-[ef]+$/,
  };
  const target = rest.pop();
  if (!Object.hasOwn(flags, bin) || !target || target.startsWith('-') || !read(target) ||
      !rest.every((a, i) => (a === '--' && i === rest.length - 1) || flags[bin].test(a))) return review;
  return { kind: 'lookup', target };
}
