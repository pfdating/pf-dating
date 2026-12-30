CREATE DATABASE IF NOT EXISTS pf_dating
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE pf_dating;

-- Enable scheduled events (if restricted on a cloud host, main.py also sweeps on read/write)
-- SET GLOBAL event_scheduler = ON;

CREATE TABLE IF NOT EXISTS Users (
  UserID          INT AUTO_INCREMENT PRIMARY KEY,
  Email           VARCHAR(255) NOT NULL UNIQUE,
  PasswordHash    VARCHAR(255) NOT NULL,
  FirstName       VARCHAR(60)  NOT NULL,
  LastName        VARCHAR(60)  NOT NULL,
  Gender          ENUM('M', 'F', 'OTHER') NOT NULL,
  Birthday        DATE NOT NULL,
  City            VARCHAR(80)  NOT NULL,
  Latitude        DECIMAL(9, 6) NOT NULL,
  Longitude       DECIMAL(9, 6) NOT NULL,
  Bio             VARCHAR(500) NOT NULL DEFAULT '',
  Intent          ENUM('RELATIONSHIP', 'MARRIAGE', 'FRIENDS', 'CASUAL') NOT NULL DEFAULT 'RELATIONSHIP',
  EmailVerified   BOOLEAN NOT NULL DEFAULT FALSE,
  Verified18Plus  BOOLEAN NOT NULL DEFAULT TRUE,
  MinAge          TINYINT UNSIGNED NOT NULL DEFAULT 18,
  MaxAge          TINYINT UNSIGNED NOT NULL DEFAULT 45,
  MaxDistance     SMALLINT UNSIGNED NOT NULL DEFAULT 400,
  PreferredGender ENUM('ALL', 'M', 'F', 'OTHER') NOT NULL DEFAULT 'ALL',
  Role            ENUM('USER', 'ADMIN') NOT NULL DEFAULT 'USER',
  CreatedAt       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_users_prefs CHECK (MinAge >= 18 AND MaxAge >= MinAge AND MaxDistance BETWEEN 1 AND 1000)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS Photos (
  UserID    INT NOT NULL,
  PhotoNo   TINYINT UNSIGNED NOT NULL,
  PhotoURL  VARCHAR(500) NOT NULL,
  PRIMARY KEY (UserID, PhotoNo),
  FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS InterestTags (
  TagID      INT AUTO_INCREMENT PRIMARY KEY,
  TagName    VARCHAR(60) NOT NULL UNIQUE,
  TagNameZH  VARCHAR(60) NOT NULL,
  Category   VARCHAR(40) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS UserInterest (
  UserID INT NOT NULL,
  TagID  INT NOT NULL,
  PRIMARY KEY (UserID, TagID),
  FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE CASCADE,
  FOREIGN KEY (TagID)  REFERENCES InterestTags(TagID) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Omit ON DELETE CASCADE on columns referenced inside MySQL 8.0 CHECK constraints
CREATE TABLE IF NOT EXISTS Swipes (
  SwipeID   INT AUTO_INCREMENT PRIMARY KEY,
  SwiperID  INT NOT NULL,
  TargetID  INT NOT NULL,
  Action    ENUM('LIKE', 'PASS', 'SUPER') NOT NULL,
  SwipeTime DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_swipe_pair (SwiperID, TargetID),
  CONSTRAINT chk_swipes_not_self CHECK (SwiperID <> TargetID),
  FOREIGN KEY (SwiperID) REFERENCES Users(UserID),
  FOREIGN KEY (TargetID) REFERENCES Users(UserID),
  INDEX idx_swipes_target (TargetID, SwiperID, Action)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS Matches (
  MatchID     INT AUTO_INCREMENT PRIMARY KEY,
  UserAID     INT NOT NULL,
  UserBID     INT NOT NULL,
  Status      ENUM('PENDING', 'ACTIVE', 'EXPIRED', 'CANCELLED') NOT NULL DEFAULT 'PENDING',
  CreatedAt   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ExpireTime  DATETIME NOT NULL,
  UNIQUE KEY uq_match_pair (UserAID, UserBID),
  CONSTRAINT chk_match_order CHECK (UserAID < UserBID),
  FOREIGN KEY (UserAID) REFERENCES Users(UserID),
  FOREIGN KEY (UserBID) REFERENCES Users(UserID),
  INDEX idx_matches_expire (Status, ExpireTime)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS Messages (
  MessageID  INT AUTO_INCREMENT PRIMARY KEY,
  MatchID    INT NOT NULL,
  SenderID   INT NOT NULL,
  Content    VARCHAR(1000) NOT NULL,
  SentTime   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (MatchID)  REFERENCES Matches(MatchID),
  FOREIGN KEY (SenderID) REFERENCES Users(UserID),
  INDEX idx_messages_match (MatchID, SentTime)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS Reports (
  ReportID    INT AUTO_INCREMENT PRIMARY KEY,
  ReporterID  INT NOT NULL,
  ReportedID  INT NOT NULL,
  Reason      VARCHAR(500) NOT NULL,
  Status      ENUM('OPEN', 'RESOLVED', 'DISMISSED') NOT NULL DEFAULT 'OPEN',
  CreatedAt   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_reports_not_self CHECK (ReporterID <> ReportedID),
  FOREIGN KEY (ReporterID) REFERENCES Users(UserID),
  FOREIGN KEY (ReportedID) REFERENCES Users(UserID)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS Blocks (
  BlockerID INT NOT NULL,
  BlockedID INT NOT NULL,
  CreatedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (BlockerID, BlockedID),
  CONSTRAINT chk_blocks_not_self CHECK (BlockerID <> BlockedID),
  FOREIGN KEY (BlockerID) REFERENCES Users(UserID),
  FOREIGN KEY (BlockedID) REFERENCES Users(UserID)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS DailyRecommendation (
  UserID          INT NOT NULL,
  TargetID        INT NOT NULL,
  RecDate         DATE NOT NULL,
  Score           TINYINT UNSIGNED NOT NULL,
  DistanceKm      SMALLINT UNSIGNED NOT NULL,
  SharedInterests TINYINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (UserID, TargetID, RecDate),
  FOREIGN KEY (UserID)   REFERENCES Users(UserID) ON DELETE CASCADE,
  FOREIGN KEY (TargetID) REFERENCES Users(UserID) ON DELETE CASCADE,
  INDEX idx_rec_lookup (UserID, RecDate, Score DESC)
) ENGINE=InnoDB;

-- Base interest tags
INSERT IGNORE INTO InterestTags (TagID, TagName, TagNameZH, Category) VALUES
  (1,  'Coffee',        '手沖咖啡', 'Lifestyle'),
  (2,  'Gym & Running', '健身跑步', 'Fitness'),
  (3,  'Badminton',     '羽球',     'Sports'),
  (4,  'Music & Piano', '音樂鋼琴', 'Arts'),
  (5,  'Cooking',       '料理烘焙', 'Food'),
  (6,  'Movies',        '電影',     'Entertainment'),
  (7,  'Travel',        '旅遊',     'Lifestyle'),
  (8,  'Gaming',        '電玩遊戲', 'Entertainment'),
  (9,  'Reading',       '閱讀',     'Growth'),
  (10, 'Photography',   '攝影',     'Arts'),
  (11, 'Pets',          '毛小孩',   'Lifestyle'),
  (12, 'Food Hunting',  '探店美食', 'Food');

-- -------------------------------------------------------------------------
-- Triggers & Scheduled Event (Database-Enforced Business Rules)
-- -------------------------------------------------------------------------
DROP TRIGGER IF EXISTS trg_users_age_18_bi;
DROP TRIGGER IF EXISTS trg_messages_validate_bi;
DROP TRIGGER IF EXISTS trg_messages_activate_ai;
DROP TRIGGER IF EXISTS trg_blocks_cancel_match_ai;
DROP EVENT   IF EXISTS evt_expire_pending_matches;

DELIMITER $$

-- 1. Enforce 18+ age verification at the database layer
CREATE TRIGGER trg_users_age_18_bi
BEFORE INSERT ON Users
FOR EACH ROW
BEGIN
  IF TIMESTAMPDIFF(YEAR, NEW.Birthday, CURDATE()) < 18 THEN
    SIGNAL SQLSTATE '45000'
      SET MESSAGE_TEXT = 'Registration denied: users must be at least 18 years old.';
  END IF;
END$$

-- 2. Block invalid / expired / cancelled / non-participant messages
CREATE TRIGGER trg_messages_validate_bi
BEFORE INSERT ON Messages
FOR EACH ROW
BEGIN
  DECLARE v_a INT DEFAULT NULL;
  DECLARE v_b INT DEFAULT NULL;
  DECLARE v_status VARCHAR(20) DEFAULT NULL;
  DECLARE v_exp DATETIME DEFAULT NULL;
  DECLARE v_blocked INT DEFAULT 0;

  SELECT UserAID, UserBID, Status, ExpireTime
    INTO v_a, v_b, v_status, v_exp
    FROM Matches
   WHERE MatchID = NEW.MatchID;

  IF v_status IS NULL THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Match not found.';
  END IF;

  IF NEW.SenderID <> v_a AND NEW.SenderID <> v_b THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Sender is not part of this match.';
  END IF;

  IF v_status IN ('EXPIRED', 'CANCELLED') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'This match is closed and cannot accept messages.';
  END IF;

  IF v_status = 'PENDING' AND NOW() >= v_exp THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'This match has expired after 72 hours.';
  END IF;

  SELECT COUNT(*) INTO v_blocked
    FROM Blocks
   WHERE (BlockerID = v_a AND BlockedID = v_b)
      OR (BlockerID = v_b AND BlockedID = v_a);

  IF v_blocked > 0 THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Messaging is blocked between these users.';
  END IF;
END$$

-- 3. Promote PENDING -> ACTIVE as soon as both users send >= 1 message within 72h
CREATE TRIGGER trg_messages_activate_ai
AFTER INSERT ON Messages
FOR EACH ROW
BEGIN
  DECLARE v_senders INT DEFAULT 0;

  SELECT COUNT(DISTINCT SenderID) INTO v_senders
    FROM Messages
   WHERE MatchID = NEW.MatchID;

  IF v_senders >= 2 THEN
    UPDATE Matches
       SET Status = 'ACTIVE'
     WHERE MatchID = NEW.MatchID
       AND Status = 'PENDING'
       AND NOW() < ExpireTime;
  END IF;
END$$

-- 4. Automatically cancel any match when one user blocks the other
CREATE TRIGGER trg_blocks_cancel_match_ai
AFTER INSERT ON Blocks
FOR EACH ROW
BEGIN
  UPDATE Matches
     SET Status = 'CANCELLED'
   WHERE UserAID = LEAST(NEW.BlockerID, NEW.BlockedID)
     AND UserBID = GREATEST(NEW.BlockerID, NEW.BlockedID)
     AND Status IN ('PENDING', 'ACTIVE');
END$$

-- 5. Scheduled 72-hour expiry sweep (every 5 minutes)
CREATE EVENT evt_expire_pending_matches
ON SCHEDULE EVERY 5 MINUTE
DO
BEGIN
  UPDATE Matches
     SET Status = 'EXPIRED'
   WHERE Status = 'PENDING'
     AND ExpireTime <= NOW();
END$$

DELIMITER ;