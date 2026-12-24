-- Search index for the public page. Safe to run every time the database is opened:
-- the index is filled once, then the triggers keep it current. Rescoring doesn't touch it.
CREATE VIRTUAL TABLE IF NOT EXISTS cves_fts USING fts5(
  id, title, vendor, product, description,
  content='cves', content_rowid='rowid', detail='none', prefix='3');
CREATE TRIGGER IF NOT EXISTS cves_fts_insert AFTER INSERT ON cves BEGIN
  INSERT INTO cves_fts(rowid,id,title,vendor,product,description)
    VALUES(new.rowid,new.id,new.title,new.vendor,new.product,new.description);
END;
CREATE TRIGGER IF NOT EXISTS cves_fts_delete AFTER DELETE ON cves BEGIN
  INSERT INTO cves_fts(cves_fts,rowid,id,title,vendor,product,description)
    VALUES('delete',old.rowid,old.id,old.title,old.vendor,old.product,old.description);
END;
CREATE TRIGGER IF NOT EXISTS cves_fts_update AFTER UPDATE OF title,vendor,product,description ON cves
WHEN old.title IS NOT new.title OR old.vendor IS NOT new.vendor
  OR old.product IS NOT new.product OR old.description IS NOT new.description BEGIN
  INSERT INTO cves_fts(cves_fts,rowid,id,title,vendor,product,description)
    VALUES('delete',old.rowid,old.id,old.title,old.vendor,old.product,old.description);
  INSERT INTO cves_fts(rowid,id,title,vendor,product,description)
    VALUES(new.rowid,new.id,new.title,new.vendor,new.product,new.description);
END;
INSERT INTO cves_fts(cves_fts) SELECT 'rebuild' WHERE NOT EXISTS(SELECT 1 FROM state WHERE key='search_built');
INSERT OR IGNORE INTO state VALUES('search_built','1');
CREATE INDEX IF NOT EXISTS cves_exploited ON cves(id) WHERE exploitation='active';
CREATE INDEX IF NOT EXISTS cves_unscored ON cves(id) WHERE cvss IS NULL;
CREATE INDEX IF NOT EXISTS cves_published ON cves(published);
