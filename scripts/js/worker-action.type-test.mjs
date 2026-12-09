import { validateActions } from '../../workers/browser-playwright/validation.mjs';

/** @param {unknown} input */
function checkActionTypes(input) {
  for (const action of validateActions(input)) {
    if (action.type === 'press') {
      action.key.toUpperCase();
      // @ts-expect-error A validated key is a string, not an unchecked value.
      action.key.toFixed();
      // @ts-expect-error Only set_files validates files, even when supplied on press.
      action.files?.map(String);
    } else if (action.type === 'set_files') {
      action.files.map(file => file.toUpperCase());
      // @ts-expect-error A validated path is a string, not an unchecked element.
      action.files[0].toFixed();
      // @ts-expect-error Only press validates key.
      action.key?.toUpperCase();
    } else if (action.type === 'drag') {
      action.source_ref?.toUpperCase();
      action.target_selector?.toUpperCase();
      // @ts-expect-error Drag checks prefixed targets, not selector.
      action.selector?.toUpperCase();
    } else if (action.type === 'wait') {
      action.duration_ms.toFixed();
      // @ts-expect-error Wait does not validate an optional ref.
      action.ref?.toUpperCase();
      if (typeof action.ref === 'string') action.ref.toUpperCase();
      // @ts-expect-error Wait does not validate a prefixed target either.
      action.source_ref?.toUpperCase();
    }
  }
}
