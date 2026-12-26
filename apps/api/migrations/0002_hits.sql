-- Daily totals only: visits from our own feed and alert links, and clicks to
-- other sites. Nothing here says who it was.
CREATE TABLE hits (
  day TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('visit', 'out')),
  key TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (day, kind, key)
);
