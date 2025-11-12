"""
Database models using SQLAlchemy
"""
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, ForeignKey, Boolean
from sqlalchemy.orm import declarative_base, relationship

# Use SQLAlchemy 2.0-style declarative_base
Base = declarative_base()


class ScanJob(Base):
    """Main scan job tracking"""
    __tablename__ = 'scan_jobs'
    
    id = Column(Integer, primary_key=True)
    target = Column(String(255), nullable=False)  # IP range or single IP
    status = Column(String(50), default='pending')  # pending, running, completed, failed
    # store timezone-aware UTC timestamps
    started_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)
    total_hosts = Column(Integer, default=0)
    alive_hosts = Column(Integer, default=0)
    
    # Relationships
    hosts = relationship('Host', back_populates='scan_job', cascade='all, delete-orphan')


class Host(Base):
    """Discovered hosts"""
    __tablename__ = 'hosts'
    
    id = Column(Integer, primary_key=True)
    scan_job_id = Column(Integer, ForeignKey('scan_jobs.id'), nullable=False)
    ip_address = Column(String(45), nullable=False)  # IPv4 or IPv6
    hostname = Column(String(255), nullable=True)
    is_alive = Column(Boolean, default=False)
    os_guess = Column(String(255), nullable=True)
    discovered_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    
    # Relationships
    scan_job = relationship('ScanJob', back_populates='hosts')
    ports = relationship('Port', back_populates='host', cascade='all, delete-orphan')
    risk_score = relationship('HostRisk', back_populates='host', uselist=False)


class Port(Base):
    """Open ports and services"""
    __tablename__ = 'ports'
    
    id = Column(Integer, primary_key=True)
    host_id = Column(Integer, ForeignKey('hosts.id'), nullable=False)
    port_number = Column(Integer, nullable=False)
    protocol = Column(String(10), default='tcp')  # tcp, udp
    state = Column(String(20), default='open')  # open, closed, filtered
    service_name = Column(String(100), nullable=True)
    service_product = Column(String(255), nullable=True)
    service_version = Column(String(100), nullable=True)
    banner = Column(Text, nullable=True)
    scanned_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    
    # Relationships
    host = relationship('Host', back_populates='ports')
    vulnerabilities = relationship('Vulnerability', back_populates='port', cascade='all, delete-orphan')


class Vulnerability(Base):
    """CVE vulnerabilities found"""
    __tablename__ = 'vulnerabilities'
    
    id = Column(Integer, primary_key=True)
    port_id = Column(Integer, ForeignKey('ports.id'), nullable=False)
    cve_id = Column(String(50), nullable=False)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)
    severity = Column(String(20), nullable=True)  # critical, high, medium, low
    description = Column(Text, nullable=True)
    published_date = Column(DateTime, nullable=True)
    references = Column(Text, nullable=True)  # JSON string
    source = Column(String(50), nullable=True)  # nvd, vulners, osv
    
    # Relationships
    port = relationship('Port', back_populates='vulnerabilities')


class HostRisk(Base):
    """Risk assessment for each host"""
    __tablename__ = 'host_risks'
    
    id = Column(Integer, primary_key=True)
    host_id = Column(Integer, ForeignKey('hosts.id'), nullable=False, unique=True)
    risk_score = Column(Float, default=0.0)
    risk_level = Column(String(20), default='none')  # critical, high, medium, low, none
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    calculated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    
    # Relationships
    host = relationship('Host', back_populates='risk_score')