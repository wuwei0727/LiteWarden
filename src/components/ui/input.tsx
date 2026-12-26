import { Eye, EyeOff } from "lucide-react";
import * as React from "react";
import { cn } from "@/lib/utils";

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      "flex h-9 w-full rounded-lg border border-border bg-surface px-3 py-1.5 text-sm text-fg placeholder:text-fg-subtle transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50 focus-visible:border-primary disabled:cursor-not-allowed disabled:opacity-50",
      className,
    )}
    {...props}
  />
));
Input.displayName = "Input";

type SecretInputProps = Omit<React.ComponentPropsWithoutRef<"input">, "type"> & {
  label: string;
  wrapperClassName?: string;
  masked?: boolean;
};

export function SecretInput({
  label, wrapperClassName, masked = true, className, ...props
}: SecretInputProps) {
  const [visible, setVisible] = React.useState(false);
  const action = (visible ? "隐藏" : "显示") + label;

  React.useEffect(() => {
    if (!masked || props.value === "") setVisible(false);
  }, [masked, props.value]);

  React.useEffect(() => {
    if (!visible) return;
    const hide = () => setVisible(false);
    window.addEventListener("blur", hide);
    return () => window.removeEventListener("blur", hide);
  }, [visible]);

  return (
    <div className={cn("relative min-w-0", wrapperClassName)}>
      <Input
        {...props}
        aria-label={label}
        autoComplete={props.autoComplete ?? "off"}
        spellCheck={false}
        type={masked && !visible ? "password" : "text"}
        className={cn(className, masked && "pr-9")}
      />
      {masked && (
        <button
          type="button"
          disabled={props.disabled}
          aria-label={action}
          title={action}
          onMouseDown={e => e.preventDefault()}
          onClick={() => setVisible(v => !v)}
          className="absolute inset-y-0 right-0 grid w-9 place-items-center rounded-lg text-fg-muted hover:text-primary focus-visible:ring-2 focus-visible:ring-primary/50"
        >
          {visible ? <EyeOff size={15} /> : <Eye size={15} />}
        </button>
      )}
    </div>
  );
}
