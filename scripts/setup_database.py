"""
Setup database - Create database and tables
Run this script first before using the scanner
"""
import sys
import os
from loguru import logger
import pymysql
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Add project root to path
# Ensure project root (one level above scripts/) is on sys.path so we can import
# top-level packages like `config` and `src` when running this script directly.
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from config.settings import DATABASE, LOGGING
from src.storage.database import db

# Configure logger
logger.add(
    LOGGING['log_dir'] / 'setup.log',
    rotation=LOGGING['rotation'],
    retention=LOGGING['retention'],
    format=LOGGING['format'],
    level=LOGGING['level']
)


def create_mysql_database():
    """Create MySQL database if not exists"""
    config = DATABASE['mysql']
    
    try:
        # Connect without specifying database
        connection = pymysql.connect(
            host=config['host'],
            port=config['port'],
            user=config['user'],
            password=config['password']
        )
        
        cursor = connection.cursor()
        
        # Create database
        db_name = config['database']
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {db_name} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
        logger.success(f"Database '{db_name}' created or already exists")
        
        # Show databases
        cursor.execute("SHOW DATABASES")
        databases = cursor.fetchall()
        logger.info(f"Available databases: {[db[0] for db in databases]}")
        
        cursor.close()
        connection.close()
        
        return True
        
    except Exception as e:
        logger.error(f"Failed to create database: {e}")
        return False


def setup_database(db_type='sqlite'):
    """Setup database and create tables"""
    
    logger.info(f"Setting up {db_type.upper()} database...")
    
    # Create MySQL database if needed
    if db_type == 'mysql':
        if not create_mysql_database():
            return False
    
    # Connect to database
    db.db_type = db_type
    db.connect()
    
    # Create tables
    db.create_tables()
    
    logger.success("✅ Database setup completed!")
    
    # Test connection
    session = db.get_session()
    try:
        from src.storage.models import ScanJob
        count = session.query(ScanJob).count()
        logger.info(f"Current scan jobs in database: {count}")
    except Exception as e:
        logger.error(f"Failed to query database: {e}")
    finally:
        session.close()
    
    db.close()
    return True


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Setup database for vulnerability scanner')
    parser.add_argument(
        '--type',
        choices=['sqlite', 'mysql'],
        default=DATABASE['type'],
        help='Database type (default: from .env or sqlite)'
    )
    
    args = parser.parse_args()
    
    print("""
╔═══════════════════════════════════════════════════════════╗
║   Network Vulnerability Scanner - Database Setup          ║
╚═══════════════════════════════════════════════════════════╝
    """)
    
    logger.info(f"Database Type: {args.type.upper()}")
    
    if args.type == 'mysql':
        config = DATABASE['mysql']
        logger.info(f"MySQL Host: {config['host']}:{config['port']}")
        logger.info(f"MySQL User: {config['user']}")
        logger.info(f"MySQL Database: {config['database']}")
    
    # Run setup
    success = setup_database(db_type=args.type)
    
    if success:
        print("\n✅ Database setup successful!")
        print(f"   You can now run the scanner with {args.type.upper()} database")
    else:
        print("\n❌ Database setup failed!")
        print("   Check logs/setup.log for details")
        sys.exit(1)