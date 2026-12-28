import type { PropsWithChildren } from "react";

export function PageContainer({ children }: PropsWithChildren) {
  return (
    <div className="mx-auto max-w-[1500px] px-4 py-6 sm:px-7 xl:px-10 xl:py-8">
      {children}
    </div>
  );
}
