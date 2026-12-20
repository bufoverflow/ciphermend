// A small JSX factory lets the same badge render offline in Node and Chromium.
export type Badge = { label: string, text: string }

export function render<Props>(component: (props: Props) => Badge, props: Props): Badge {
  return component(props)
}

export declare namespace render {
  namespace JSX {
    type Element = Badge
  }
}
