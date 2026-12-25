import { strength } from "./strength";
self.onmessage = ({ data }: MessageEvent<[string, string, string, string][]>) => {
  const scores = data.map(([id, password, user, name]) => [id, strength(password, user, name)]);
  self.postMessage(scores);
};
