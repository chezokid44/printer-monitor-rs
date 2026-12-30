-- Folders inside a site, such as buildings and floors. `parent_id` is another
-- folder of the same site, or NULL at the top level.
CREATE TABLE IF NOT EXISTS site_folders (
    id INT PRIMARY KEY AUTO_INCREMENT,
    site_id INT NOT NULL,
    parent_id INT NULL,
    name VARCHAR(100) NOT NULL
) ENGINE=InnoDB;
