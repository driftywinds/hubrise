import { marked } from 'marked';
import DOMPurify from 'dompurify';

DOMPurify.addHook('afterSanitizeAttributes', (node) => {
  if (node.tagName === 'A') { node.setAttribute('target', '_blank'); node.setAttribute('rel', 'noopener noreferrer'); }
  if (node.tagName === 'IMG') { node.setAttribute('loading', 'lazy'); node.setAttribute('referrerpolicy', 'no-referrer'); }
});

const TAGS = ['h1','h2','h3','h4','h5','h6','p','br','hr','ul','ol','li','strong','em','a','code','pre','blockquote','table','thead','tbody','tr','th','td','span','img','del','ins','sub','sup','details','summary'];
const ATTRS = ['href','src','alt','title','class','id','target','rel','colspan','rowspan','start','type'];

const esc = (t) => { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; };

export function renderMarkdown(text) {
  if (!text) return '';
  try { return DOMPurify.sanitize(marked.parse(text, { async: false }), { ALLOWED_TAGS: TAGS, ALLOWED_ATTR: ATTRS }); }
  catch { return esc(text); }
}
