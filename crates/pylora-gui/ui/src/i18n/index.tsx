import { createContext, useContext, useMemo, type ReactNode } from 'react'
import {
  SUPPORTED_LOCALES,
  translate,
  type I18nKey,
  type I18nParams,
} from './en'

export { SUPPORTED_LOCALES, translate, type I18nKey, type I18nParams }
export { en } from './en'

/** Standalone translator; uses English unless a locale is supplied. */
export function t(key: string, params?: I18nParams, locale = 'en'): string {
  return translate(locale, key, params)
}

export interface I18nValue {
  locale: string
  t: (key: string, params?: I18nParams) => string
}

function normalizeLocale(locale: string | null | undefined): string {
  if (!locale) return 'en'
  return SUPPORTED_LOCALES.some(row => row.code === locale) ? locale : 'en'
}

const defaultValue: I18nValue = {
  locale: 'en',
  t: (key, params) => translate('en', key, params),
}

const I18nContext = createContext<I18nValue>(defaultValue)

export function I18nProvider({
  locale,
  children,
}: {
  locale?: string | null
  children: ReactNode
}) {
  const resolved = normalizeLocale(locale)
  const value = useMemo<I18nValue>(
    () => ({
      locale: resolved,
      t: (key, params) => translate(resolved, key, params),
    }),
    [resolved],
  )
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18nValue {
  return useContext(I18nContext)
}
