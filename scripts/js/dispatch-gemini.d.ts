declare namespace DispatchGemini {
  type Awaitable<T> = T | Promise<T>;
  type Role = "textbox" | "button" | "menuitem" | "menuitemradio" | "alert" | "status";
  /** Quota notice for the marked turn. Use `unknown` when no content could be read. */
  type QuotaNotice = boolean | "unknown";
  type PickerMode =
    | "hydrogen_high"
    | "hydrogen_other"
    | "neon_high"
    | "neon_other_effort"
    | "other_mode"
    | "unknown";

  interface Locator {
    count?: () => Promise<number>;
    first?: () => Locator;
    nth: (index: number) => Locator;
    waitFor?: (options: { state: "visible"; timeout: number }) => Promise<void>;
    isVisible: () => Promise<boolean>;
    isEnabled?: () => Promise<boolean>;
    getAttribute?: (name: string) => Promise<string | null>;
    isChecked?: () => Promise<boolean>;
    click: () => Promise<void>;
    filter?: (options: { hasText: RegExp }) => Locator;
    allInnerTexts?: () => Promise<string[]>;
    allTextContents?: () => Promise<string[]>;
    innerText?: () => Promise<string>;
    textContent?: () => Promise<string | null>;
    locator?: (selector: string) => Locator;
    evaluateAll?: <R, A>(pageFunction: (elements: PageElement[], arg: A) => R, arg: A) => Promise<R>;
  }

  /** Subset of the DOM `Element` interface read in the page. */
  interface PageElement {
    tagName?: string;
    value?: string;
    innerText?: string;
    textContent?: string | null;
    closest?: (selector: string) => unknown;
    querySelector?: (selectors: string) => unknown;
    querySelectorAll?: (selectors: string) => ArrayLike<PageElement>;
    getAttribute?: (name: string) => string | null;
    checkVisibility?: (options?: { visibilityProperty?: boolean; opacityProperty?: boolean }) => boolean;
    getBoundingClientRect?: () => { width: number; height: number };
  }

  interface Playwright {
    url?: () => Awaitable<unknown>;
    getByRole: (
      role: Role,
      options?: { name?: string | RegExp; exact?: boolean },
    ) => Locator;
    locator?: (selector: string) => Locator;
    domSnapshot?: () => Promise<unknown>;
  }

  interface Accessibility {
    get: (target: "state", options: { disableDiffing: true }) => Promise<unknown>;
    typeText?: (index: number | null, text: string) => Promise<void>;
    paste?: (index: number | null, text: string) => Promise<void>;
    pressKey: (index: number | null, key: string) => Promise<void>;
  }

  type ChromeAccessibility = Accessibility & {
    typeText: NonNullable<Accessibility["typeText"]>;
  };
  type IabAccessibility = Accessibility & {
    paste: NonNullable<Accessibility["paste"]>;
  };

  interface Tab {
    url?: string | (() => Awaitable<unknown>);
    playwright: Playwright;
    ax: Accessibility;
  }

  interface SendInput {
    tab?: Tab;
    threadUrl?: unknown;
    marker?: unknown;
    message?: unknown;
    browserId?: unknown;
    waitForIdleMs?: unknown;
    requestedModel?: unknown;
    restoreNeonHigh?: unknown;
    sleep?: (ms: number) => unknown;
    now?: () => number;
  }

  type ObserveInput = Pick<SendInput, "tab" | "threadUrl" | "marker">;

  interface RecoveryInput extends Pick<SendInput, "tab" | "threadUrl"> {
    startMarker?: unknown;
    workMarker?: unknown;
    expectedThreadHash?: unknown;
  }

  interface SendResult {
    status: "not_sent" | "submitted" | "uncertain";
    ok: boolean;
    uncertain: boolean;
    sendBoundaryCrossed: boolean;
    reasonCode: string;
    deduped?: boolean;
    threadHash?: string | null;
    modelRestored?: boolean;
  }

  interface ModelEvidence {
    substitution: "unknown" | "explicit_fallback_banner";
    demandNotice: boolean;
    subsequentSelector: PickerMode;
    turnMatched: boolean;
    isLastTurn: boolean;
    quotaNotice: QuotaNotice;
  }

  type RecoveryResult =
    | { ok: false; reasonCode: string }
    | {
        ok: true;
        reasonCode: "verified";
        threadHash: string;
        uiModelEvidence: ModelEvidence;
      };
}
