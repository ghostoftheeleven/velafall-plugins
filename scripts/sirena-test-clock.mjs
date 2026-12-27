import { mock } from 'node:test';

// Управляем только бюджетом синхронной корреляции. Даты событий и таймеры фоновой очереди остаются настоящими.
// По умолчанию одно чтение занимает микросекунду. Для проверки прерывания тест задаёт свой ход времени.
export async function timedDetection(run, elapsed = tick => tick / 1000) {
  let tick = 0;
  const clock = mock.method(performance, 'now', () => elapsed(++tick));
  try { return await run(); } finally { clock.mock.restore(); }
}
