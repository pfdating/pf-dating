import os
import bcrypt
import pymysql

def hash_pw(raw: str) -> str:
    return bcrypt.hashpw(raw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def get_conn():
    return pymysql.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "pf_dating"),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=False,
        init_command="SET time_zone = '+00:00'",
    )

DEMO_USERS = [
    ("alice@example.com",  "Alice",  "Chen",  "F",     "2004-05-14", "Kaohsiung (Sanmin)",  22.6481, 120.3198, "Weekend pour-over enthusiast & badminton regular.", "RELATIONSHIP", [1, 3, 7, 12]),
    ("brian@example.com",  "Brian",  "Lin",   "M",     "2002-09-02", "Kaohsiung (Zuoying)", 22.6870, 120.3052, "CS grad student who lifts, plays bass, and hunts beef noodles.", "RELATIONSHIP", [2, 4, 8, 12]),
    ("chloe@example.com",  "Chloe",  "Wang",  "F",     "2006-11-22", "Kaohsiung (Yanchao)", 22.7702, 120.4008, "Film photography, quiet cafés, and coastal road trips.", "RELATIONSHIP", [1, 6, 7, 10]),
    ("daniel@example.com", "Daniel", "Wu",    "M",     "2001-03-19", "Kaohsiung (Lingya)",  22.6215, 120.3301, "Home cook testing spicy recipes every Sunday.", "FRIENDS", [5, 6, 12]),
    ("eva@example.com",    "Eva",    "Hsu",   "F",     "2007-01-30", "Kaohsiung (Gushan)",  22.6524, 120.2810, "Training for a 10K and obsessed with light-roast coffee.", "RELATIONSHIP", [1, 2, 11]),
    ("felix@example.com",  "Felix",  "Tsai",  "M",     "2000-07-11", "Tainan (East)",       22.9901, 120.2230, "Strategy games, Tainan street food alleys, and hikes.", "CASUAL", [7, 8, 12]),
    ("grace@example.com",  "Grace",  "Huang", "F",     "2003-04-08", "Kaohsiung (Sanmin)",  22.6435, 120.3242, "Reading psychology books and baking cinnamon rolls.", "MARRIAGE", [1, 5, 9]),
    ("henry@example.com",  "Henry",  "Chang", "M",     "2005-08-25", "Kaohsiung (Yanchao)", 22.7689, 120.4050, "Badminton captain, synth nerd, iced Americano fan.", "FRIENDS", [1, 3, 4]),
    ("iris@example.com",   "Iris",   "Liu",   "OTHER", "2002-12-03", "Kaohsiung (Zuoying)", 22.6902, 120.3010, "Indie concerts, analog cameras, and MRT adventures.", "RELATIONSHIP", [4, 6, 10]),
    ("jay@example.com",    "Jay",    "Yang",  "M",     "1999-10-16", "Taipei (Daan)",       25.0255, 121.5450, "Designer splitting time between Taipei and Kaohsiung.", "RELATIONSHIP", [7, 10, 12]),
    ("kelly@example.com",  "Kelly",  "Su",    "F",     "2004-02-27", "Taichung (West)",     24.1425, 120.6642, "Cat mom, sci-fi movie critic, and café hopper.", "FRIENDS", [1, 6, 11]),
]

def main():
    demo_pw = os.getenv("SEED_DEMO_PW", "DemoPass123!")
    admin_pw = os.getenv("SEED_ADMIN_PW", "Mod!PF2026")
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            for email, first, last, gender, bday, city, lat, lon, bio, intent, tags in DEMO_USERS:
                cur.execute("SELECT UserID FROM Users WHERE Email=%s", (email,))
                if cur.fetchone():
                    continue
                cur.execute(
                    """INSERT INTO Users
                       (Email, PasswordHash, FirstName, LastName, Gender, Birthday, City,
                        Latitude, Longitude, Bio, Intent, EmailVerified, Verified18Plus,
                        MinAge, MaxAge, MaxDistance, PreferredGender, Role)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,TRUE,TRUE,18,99,500,'ALL','USER')""",
                    (email, hash_pw(demo_pw), first, last, gender, bday, city, lat, lon, bio, intent),
                )
                uid = cur.lastrowid
                cur.execute(
                    "INSERT IGNORE INTO Photos (UserID, PhotoNo, PhotoURL) VALUES (%s, 1, %s)",
                    (uid, f"avatar-gradient-{uid % 8}"),
                )
                for tid in tags:
                    cur.execute(
                        "INSERT IGNORE INTO UserInterest (UserID, TagID) VALUES (%s, %s)",
                        (uid, tid),
                    )

            cur.execute("SELECT UserID FROM Users WHERE Email=%s", ("mod@pfdating.local",))
            if not cur.fetchone():
                cur.execute(
                    """INSERT INTO Users
                       (Email, PasswordHash, FirstName, LastName, Gender, Birthday, City,
                        Latitude, Longitude, Bio, Intent, EmailVerified, Verified18Plus,
                        MinAge, MaxAge, MaxDistance, PreferredGender, Role)
                       VALUES (%s,%s,'Moderator','Team','OTHER','1995-01-01','Kaohsiung (Yanchao)',
                               22.7712,120.4024,'','FRIENDS',TRUE,TRUE,18,99,500,'ALL','ADMIN')""",
                    ("mod@pfdating.local", hash_pw(admin_pw)),
                )
        conn.commit()
        print("Seed completed successfully.")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

if __name__ == "__main__":
    main()