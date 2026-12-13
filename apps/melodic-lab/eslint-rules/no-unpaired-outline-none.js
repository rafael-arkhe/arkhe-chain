// @ts-check
'use strict';

const INTERACTIVE_TAGS = new Set([
  'a',
  'button',
  'input',
  'select',
  'textarea',
  'summary',
  'app-accessible-text-input',
  'app-accessible-select',
  'app-accessible-range-slider',
  'arkhe-form-field',
  'arkhe-file-upload',
]);

const INTERACTIVE_ROLES = new Set([
  'button',
  'checkbox',
  'combobox',
  'gridcell',
  'link',
  'listbox',
  'menuitem',
  'option',
  'radio',
  'slider',
  'spinbutton',
  'switch',
  'tab',
  'textbox',
]);

const CLASS_ATTRIBUTES = new Set([
  'class',
  'inputClass',
  'selectClass',
  'controlClass',
]);

const OUTLINE_NONE_RE = /\b(?:focus:|focus-visible:)?outline-none\b/;
const FOCUS_VISIBLE_OUTLINE_RE = /\bfocus-visible:outline-2\b/;

/**
 * Checks whether an Angular template Element AST node represents an interactive element.
 * @param {any} node
 * @returns {boolean}
 */
function isInteractiveElement(node) {
  const tagName = String(node.name || '').toLowerCase();
  if (INTERACTIVE_TAGS.has(tagName)) {
    return true;
  }

  const attributes = node.attributes || [];
  for (const attr of attributes) {
    if (attr.name === 'role' && INTERACTIVE_ROLES.has(String(attr.value || '').toLowerCase())) {
      return true;
    }
    if (attr.name === 'tabindex' && String(attr.value || '').trim() !== '-1') {
      return true;
    }
  }

  const inputs = node.inputs || [];
  for (const input of inputs) {
    if (input.name === 'attr.tabindex' || input.name === 'tabindex' || input.name === 'arkheScrollRegion') {
      return true;
    }
  }

  return false;
}

/**
 * Extracts raw source text from a BoundAttribute AST node when possible.
 * @param {any} inputNode
 * @param {import('eslint').SourceCode} sourceCode
 * @returns {string}
 */
function getBoundAttributeText(inputNode, sourceCode) {
  if (inputNode.valueSpan && typeof inputNode.valueSpan.start?.offset === 'number' && typeof inputNode.valueSpan.end?.offset === 'number') {
    return sourceCode.text.slice(inputNode.valueSpan.start.offset, inputNode.valueSpan.end.offset);
  }
  return String(inputNode.value?.source || '');
}

/** @type {import('eslint').Rule.RuleModule} */
const noUnpairedOutlineNone = {
  meta: {
    type: 'problem',
    docs: {
      description:
        'Disallow outline-none on interactive elements unless paired with an explicit focus-visible:outline-2 class (WCAG 2.2 SC 2.4.7 / F78).',
    },
    schema: [],
    messages: {
      unpairedOutlineNone:
        'Evite usar "outline-none" em elementos interativos sem emparelhá-lo com "focus-visible:outline-2" (WCAG 2.2 SC 2.4.7).',
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;

    function checkElement(node) {
      if (!isInteractiveElement(node)) {
        return;
      }

      for (const attr of node.attributes || []) {
        if (!CLASS_ATTRIBUTES.has(attr.name)) {
          continue;
        }
        const value = String(attr.value || '');
        if (OUTLINE_NONE_RE.test(value) && !FOCUS_VISIBLE_OUTLINE_RE.test(value)) {
          context.report({
            node: attr,
            messageId: 'unpairedOutlineNone',
          });
        }
      }

      for (const input of node.inputs || []) {
        if (!CLASS_ATTRIBUTES.has(input.name)) {
          continue;
        }
        const raw = getBoundAttributeText(input, sourceCode);
        if (OUTLINE_NONE_RE.test(raw) && !FOCUS_VISIBLE_OUTLINE_RE.test(raw)) {
          context.report({
            node: input,
            messageId: 'unpairedOutlineNone',
          });
        }
      }
    }

    return {
      'Element$1': checkElement,
      Element: checkElement,
    };
  },
};

module.exports = {
  rules: {
    'no-unpaired-outline-none': noUnpairedOutlineNone,
  },
};
