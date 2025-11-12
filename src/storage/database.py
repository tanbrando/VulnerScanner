"""
Database connection and session management
"""
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, scoped_session
from loguru import logger
import os
import sys

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.settings import DATABASE, BASE_DIR
from src.storage.models import Base


class Database:
    """Database manager class"""
    
    def __init__(self, db_type='sqlite'):
        self.db_type = db_type
        self.engine = None
        self.Session = None
        
    def connect(self):
        """Create database connection"""
        try:
            if self.db_type == 'sqlite':
                db_path = DATABASE['sqlite']['path']
                # Ensure directory exists
                db_path.parent.mkdir(parents=True, exist_ok=True)
                
                connection_string = f'sqlite:///{db_path}'
                logger.info(f"Connecting to SQLite database: {db_path}")
                
            elif self.db_type == 'mysql':
                config = DATABASE['mysql']
                connection_string = (
                    f"mysql+pymysql://{config['user']}:{config['password']}"
                    f"@{config['host']}:{config['port']}/{config['database']}"
                )
                logger.info(f"Connecting to MySQL database: {config['host']}")
            else:
                raise ValueError(f"Unsupported database type: {self.db_type}")
            
            self.engine = create_engine(
                connection_string,
                echo=False,  # Set True for SQL debugging
                pool_pre_ping=True
            )
            
            # Create session factory
            session_factory = sessionmaker(bind=self.engine)
            self.Session = scoped_session(session_factory)
            
            logger.success("Database connection established")
            return True
            
        except Exception as e:
            logger.error(f"Database connection failed: {e}")
            raise
    
    def create_tables(self):
        """Create all tables"""
        try:
            Base.metadata.create_all(self.engine)
            logger.success("Database tables created successfully")
        except Exception as e:
            logger.error(f"Failed to create tables: {e}")
            raise
    
    def get_session(self):
        """Get database session"""
        if self.Session is None:
            raise RuntimeError("Database not connected. Call connect() first.")
        return self.Session()
    
    def close(self):
        """Close database connection"""
        if self.Session:
            self.Session.remove()
        if self.engine:
            self.engine.dispose()
        logger.info("Database connection closed")


# Global database instance
db = Database(db_type=DATABASE['type'])