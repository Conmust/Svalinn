// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

/// <reference types="svelte" />
/// <reference types="vite/client" />

declare module '*.css' {
  const content: string;
  export default content;
}
interface ImportMetaEnv {
  /** Default Svalinn server address, e.g. https://chat.example.com */
  readonly VITE_API_URL?: string;
}
