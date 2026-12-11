export const db = {
  async query(sql: string, params: unknown[] = []) {
    // stand-in for the real driver
    return [] as unknown[];
  },
};
