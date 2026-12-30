-- Folders inside a site, such as buildings and floors. `parent_id` is another
-- folder of the same site, or NULL at the top level.
CREATE TABLE IF NOT EXISTS site_folders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL,
    parent_id INTEGER NULL,
    name TEXT NOT NULL
);
